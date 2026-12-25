//! Pure Teller bank matching laws and canonical source/decision values.
//!
//! The journal and register facade share this layer so native confirmation
//! reproduces the same exact pinned fallback without depending on projections.

use std::collections::{BTreeMap, BTreeSet};

use fa_model::{DecodeError, EncodeError, EntryRef, Oid, Reader, Writer, domain_digest};
use fa_money::{Amount, Side, UnitId};
use fa_time::DateDay;
use fgdb_types::VId;

use crate::{
    BenefitInterval, DecisionCandidate, DecisionCard, DecisionFeature, DecisionKind,
    DecisionReplayError, amounts_preserved, decide_bank_match,
};

pub const BANK_LINE_DOC_DOMAIN: &[u8] = b"fa:bank-line-doc:v1";
pub const RECON_MATCH_DOMAIN: &[u8] = b"fa:reconciliation-match:v1";
pub const PERSON_SELECTED_DOMAIN: &[u8] = b"fa:bank-match:person-selected:v1";
pub const PERSON_SELECTED_LAW_VERSION: u16 = 1;
/// A counterparty and a reference of 512 bytes each, joined by " | ".
const MAX_SELECTED_TEXT_BYTES: usize = 2 * 512 + 3;
/// Maximum open legs searched for multi-leg exact subset sums via Horowitz &
/// Sahni meet-in-the-middle (`fa-r8zg.34`). Larger windows ask the caller to
/// narrow the date window.
pub const MAX_COMBINATION_CANDIDATES: usize = 40;
const MAX_COMBINATION_EXAMPLES: usize = 3;

/// Errors returned by the Teller reconciliation engine and verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReconciliationError {
    InvalidField(&'static str),
    /// An exact quantity, amount, or decision feature exceeded `i128`.
    Overflow(&'static str),
    UnitMismatch {
        expected: UnitId,
        actual: UnitId,
    },
    /// A match or decision card attempted to alter a committed amount.
    AmountModified {
        // Keep the uncommon diagnostic from enlarging every matching Result.
        entry_ref: Box<EntryRef>,
        committed: Amount,
        proposed: Amount,
    },
    /// A decision card failed fallback validation or bit-for-bit replay.
    InvalidDecisionCard(DecisionReplayError),
    /// A match has a non-zero difference between bank lines and book entries
    /// that is not explained by a committed residual entry under a named law.
    UnexplainedResidual {
        bank_net_mantissa: i128,
        book_net_mantissa: i128,
        unexplained_delta: i128,
    },
    /// A residual entry was cited without naming a registered residual law.
    MissingResidualLaw,
    /// Posting on or before `reconciled_through` requires `Op::Reconcile`.
    ReconciledPeriodLocked {
        effective_date: DateDay,
        reconciled_through: DateDay,
    },
    /// `verify_reconciliation_register` detected an out-of-balance register or unposted residual.
    VerificationFailed(String),
    Encode(EncodeError),
    Decode(DecodeError),
}

impl core::fmt::Display for ReconciliationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidField(field) => write!(f, "invalid reconciliation field: {field}"),
            Self::Overflow(operation) => {
                write!(f, "reconciliation arithmetic overflow: {operation}")
            }
            Self::UnitMismatch { expected, actual } => {
                write!(
                    f,
                    "reconciliation unit mismatch: expected unit {}, got {}",
                    expected.0, actual.0
                )
            }
            Self::AmountModified {
                entry_ref,
                committed,
                proposed,
            } => write!(
                f,
                "match attempted to alter committed amount on entry {:032x}: committed {}, proposed {}",
                entry_ref.vid.0, committed.mantissa, proposed.mantissa
            ),
            Self::InvalidDecisionCard(e) => write!(f, "invalid decision card: {e}"),
            Self::UnexplainedResidual {
                bank_net_mantissa,
                book_net_mantissa,
                unexplained_delta,
            } => write!(
                f,
                "unexplained reconciliation residual: bank net {bank_net_mantissa} != book net {book_net_mantissa} (delta {unexplained_delta}); post a fee or FX entry under a named law first"
            ),
            Self::MissingResidualLaw => {
                write!(f, "residual entry must name a registered residual law")
            }
            Self::ReconciledPeriodLocked {
                effective_date,
                reconciled_through,
            } => write!(
                f,
                "effective date {effective_date} is on or before reconciled_through {reconciled_through}; `reconcile` capability is required"
            ),
            Self::VerificationFailed(why) => write!(f, "reconciliation verification failed: {why}"),
            Self::Encode(e) => write!(f, "{e}"),
            Self::Decode(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for ReconciliationError {}

impl From<EncodeError> for ReconciliationError {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

impl From<DecodeError> for ReconciliationError {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

impl From<DecisionReplayError> for ReconciliationError {
    fn from(e: DecisionReplayError) -> Self {
        Self::InvalidDecisionCard(e)
    }
}

/// Content-addressed `BankLine` document derived from an imported bank statement
/// (`DERIVED_FROM` `statement_oid`, plan §9.5, §15.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankStatementLine {
    pub statement_oid: Oid,
    pub statement_seq: u64,
    pub line_ordinal: u32,
    pub booking_date: DateDay,
    pub value_date: DateDay,
    /// On a bank statement: `Side::Credit` (`CRDT`) is a cash deposit/inflow (`+`),
    /// `Side::Debit` (`DBIT`) is a cash withdrawal/outflow (`-`).
    pub side: Side,
    pub amount: Amount,
    pub counterparty: String,
    pub reference: String,
}

impl BankStatementLine {
    /// Signed cash delta from the bank account's perspective (`+` inflow, `-` outflow).
    #[must_use]
    pub const fn signed_cash_delta(&self) -> i128 {
        match self.side {
            Side::Credit => self.amount.mantissa,
            Side::Debit => -self.amount.mantissa,
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ReconciliationError> {
        if self.amount.mantissa <= 0 {
            return Err(ReconciliationError::InvalidField("amount.mantissa"));
        }
        let mut w = Writer::with_capacity(160);
        w.bytes(BANK_LINE_DOC_DOMAIN)
            .fixed(&self.statement_oid.0)
            .u64(self.statement_seq)
            .u32(self.line_ordinal)
            .i32(self.booking_date.0)
            .i32(self.value_date.0)
            .u8(self.side as u8)
            .u32(self.amount.unit.0)
            .i128(self.amount.mantissa)
            .str(&self.counterparty)
            .str(&self.reference);
        Ok(w.finish()?)
    }

    pub fn oid(&self) -> Result<Oid, ReconciliationError> {
        let bytes = self.canonical_bytes()?;
        Ok(Oid(domain_digest(BANK_LINE_DOC_DOMAIN, &[&bytes])))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ReconciliationError> {
        let mut r = Reader::new(bytes);
        if r.bytes(64, "bank_line.domain")? != BANK_LINE_DOC_DOMAIN {
            return Err(ReconciliationError::Decode(r.invalid("bank_line.domain")));
        }
        let statement_oid = Oid(r.fixed("bank_line.statement_oid")?);
        let statement_seq = r.u64("bank_line.statement_seq")?;
        let line_ordinal = r.u32("bank_line.line_ordinal")?;
        let booking_date = DateDay(r.i32("bank_line.booking_date")?);
        let value_date = DateDay(r.i32("bank_line.value_date")?);
        let side = match r.u8("bank_line.side")? {
            0 => Side::Debit,
            1 => Side::Credit,
            _ => return Err(ReconciliationError::Decode(r.invalid("bank_line.side"))),
        };
        let unit = UnitId(r.u32("bank_line.unit")?);
        let mantissa = r.i128("bank_line.mantissa")?;
        let counterparty = r.str(512, "bank_line.counterparty")?.to_string();
        let reference = r.str(512, "bank_line.reference")?.to_string();
        r.finish()?;
        let line = Self {
            statement_oid,
            statement_seq,
            line_ordinal,
            booking_date,
            value_date,
            side,
            amount: Amount::new(unit, mantissa),
            counterparty,
            reference,
        };
        if line.amount.mantissa <= 0 {
            return Err(ReconciliationError::InvalidField("amount.mantissa"));
        }
        Ok(line)
    }
}

/// Candidate book entry leg on the bank's GL cash account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookCandidateEntry {
    pub entry_ref: EntryRef,
    pub entry_ordinal: u64,
    pub effective_date: DateDay,
    /// On an asset Cash account in the book: `Side::Debit` is a cash inflow (`+`),
    /// `Side::Credit` is a cash outflow (`-`).
    pub side: Side,
    pub amount: Amount,
    pub counterparty: String,
    pub reference: String,
}

impl BookCandidateEntry {
    /// Signed cash delta on the asset Cash account (`+` Debit inflow, `-` Credit outflow).
    #[must_use]
    pub const fn signed_cash_delta(&self) -> i128 {
        match self.side {
            Side::Debit => self.amount.mantissa,
            Side::Credit => -self.amount.mantissa,
        }
    }
}

/// Normalize a counterparty name by lowercasing ASCII, stripping punctuation,
/// and removing common corporate suffixes (`inc`, `llc`, `ltd`, `corp`, `co`).
#[must_use]
pub fn normalize_counterparty(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect();
    let stop_words = ["inc", "llc", "ltd", "corp", "corporation", "co", "the"];
    cleaned
        .split_whitespace()
        .filter(|tok| !stop_words.contains(tok))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Normalize a reference token by trimming and lowercasing ASCII alphanumeric characters.
#[must_use]
pub fn normalize_reference(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// Configuration for the Teller candidate generator and adaptive matcher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatcherConfig {
    pub policy_epoch: Option<[u8; 32]>,
    pub enforced_policy_epoch: [u8; 32],
    /// Maximum allowed `|booking_date - effective_date|` in days.
    pub max_date_window_days: i32,
    /// When `true`, disables adaptive heuristics and runs only the pinned
    /// deterministic fallback (`exact_amount_and_date` + reference match).
    pub pinned_fallback_only: bool,
    /// Optional advisory learned similarity scores in basis points (`0..=10_000`)
    /// keyed by `(bank_line_oid, entry_ordinal)`. Marked `advisory = true` on
    /// every [`DecisionCard`] so they can never override analytic rules.
    pub advisory_learned_scores_bps: BTreeMap<(Oid, u64), i128>,
}

/// Committed residual entry (e.g., bank wire fee or FX settlement difference)
/// that explains the exact difference between matched bank lines and book entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResidualExplanation {
    pub residual_entry_ref: EntryRef,
    /// Signed cash delta of the residual entry on the cash account.
    pub signed_cash_delta: i128,
    /// Named rounding, fee, or FX law (`fx_laws.toml` or `rounding_laws.toml`).
    pub law_id: String,
}

/// Journaled, immutable [`ReconciliationMatch`] object (`Match` in plan §15.9, bead `fa-2ek`).
///
/// Supports one-to-one, one-to-many (one bank line split across multiple book
/// entries), and many-to-one (multiple bank lines settling one book entry), with
/// an optional [`ResidualExplanation`] when a committed fee or FX entry accounts
/// for the difference. Unmatching or replacing a match records a new object
/// naming `supersedes_match_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciliationMatch {
    pub bank_line_ids: Vec<Oid>,
    pub book_entry_refs: Vec<EntryRef>,
    pub matched_entry_ordinal: Option<u64>,
    pub residual: Option<ResidualExplanation>,
    pub decision_card: DecisionCard,
    pub principal: VId,
    pub supersedes_match_id: Option<Oid>,
}

impl ReconciliationMatch {
    /// Validate that:
    /// 1. The decision card carries the registered pinned fallback (`validate_fallback`)
    ///    and replays bit-for-bit (`verify_replay`).
    /// 2. Amounts come from the cited bank lines and committed book legs.
    /// 3. The sum of bank line cash deltas equals the sum of book entry cash
    ///    deltas plus any cited committed residual entry under a named law.
    pub fn validate(
        &self,
        enforced_policy_epoch: [u8; 32],
        bank_lines_by_id: &BTreeMap<Oid, BankStatementLine>,
        book_entries_by_ref: &BTreeMap<EntryRef, BookCandidateEntry>,
    ) -> Result<Oid, ReconciliationError> {
        self.decision_card.validate_fallback()?;
        self.decision_card.verify_replay(enforced_policy_epoch)?;
        if self.decision_card.decision_kind != DecisionKind::BankMatchHeuristic {
            return Err(ReconciliationError::InvalidField(
                "bank match decision kind",
            ));
        }

        if self.bank_line_ids.is_empty() {
            return Err(ReconciliationError::InvalidField("bank_line_ids"));
        }

        let mut bank_net: i128 = 0;
        let mut expected_unit: Option<UnitId> = None;
        let mut seen_bank_ids = BTreeSet::new();
        for id in &self.bank_line_ids {
            if !seen_bank_ids.insert(*id) {
                return Err(ReconciliationError::InvalidField(
                    "duplicate bank_line_id in match",
                ));
            }
            let Some(line) = bank_lines_by_id.get(id) else {
                return Err(ReconciliationError::InvalidField("unknown bank_line_id"));
            };
            if line.amount.mantissa <= 0 {
                return Err(ReconciliationError::InvalidField("bank line amount"));
            }
            if line.oid()? != *id {
                return Err(ReconciliationError::InvalidField("bank line identity"));
            }
            if let Some(u) = expected_unit {
                if line.amount.unit != u {
                    return Err(ReconciliationError::UnitMismatch {
                        expected: u,
                        actual: line.amount.unit,
                    });
                }
            } else {
                expected_unit = Some(line.amount.unit);
            }
            bank_net = bank_net
                .checked_add(line.signed_cash_delta())
                .ok_or(ReconciliationError::InvalidField("bank_net overflow"))?;
        }

        let committed_cash_delta = |reference: &EntryRef| {
            let Some(entry) = book_entries_by_ref.get(reference) else {
                return Err(ReconciliationError::InvalidField("unknown book_entry_ref"));
            };
            if entry.entry_ref != *reference {
                return Err(ReconciliationError::InvalidField("cash leg identity"));
            }
            if entry.amount.mantissa <= 0 {
                return Err(ReconciliationError::InvalidField("book entry amount"));
            }
            if let Some(u) = expected_unit
                && entry.amount.unit != u
            {
                return Err(ReconciliationError::UnitMismatch {
                    expected: u,
                    actual: entry.amount.unit,
                });
            }
            Ok(entry.signed_cash_delta())
        };

        let mut book_net: i128 = 0;
        let mut seen_book_refs = BTreeSet::new();
        for reference in &self.book_entry_refs {
            if !seen_book_refs.insert(*reference) {
                return Err(ReconciliationError::InvalidField(
                    "duplicate book_entry_ref in match",
                ));
            }
            book_net = book_net
                .checked_add(committed_cash_delta(reference)?)
                .ok_or(ReconciliationError::InvalidField("book_net overflow"))?;
        }
        let single_leg = match self.book_entry_refs.as_slice() {
            [reference] => book_entries_by_ref.get(reference),
            _ => None,
        };
        if let Some(ordinal) = self.matched_entry_ordinal
            && single_leg.is_none_or(|leg| leg.entry_ordinal != ordinal)
        {
            return Err(ReconciliationError::InvalidField(
                "matched cash leg ordinal",
            ));
        }
        if let [id] = self.bank_line_ids.as_slice() {
            if self.decision_card.state.as_slice() != id.0 {
                return Err(ReconciliationError::InvalidField(
                    "bank match decision subject",
                ));
            }
            // A grouped match or explicitly posted difference has its own
            // conservation check. An explicit superseding unmatch releases
            // the old claim even when the original candidate still exists.
            if self.book_entry_refs.len() <= 1
                && self.residual.is_none()
                && !(single_leg.is_none() && self.supersedes_match_id.is_some())
            {
                self.verify_single_selection(&bank_lines_by_id[id], single_leg)?;
            }
        }

        let residual_delta = if let Some(res) = &self.residual {
            if res.law_id.trim().is_empty() {
                return Err(ReconciliationError::MissingResidualLaw);
            }
            if seen_book_refs.is_empty() || seen_book_refs.contains(&res.residual_entry_ref) {
                return Err(ReconciliationError::InvalidField("residual cash entry"));
            }
            let actual = committed_cash_delta(&res.residual_entry_ref)?;
            if actual != res.signed_cash_delta {
                return Err(ReconciliationError::InvalidField("residual cash amount"));
            }
            actual
        } else {
            0
        };

        if !self.book_entry_refs.is_empty() {
            let total_book_with_residual = book_net
                .checked_add(residual_delta)
                .ok_or(ReconciliationError::InvalidField("residual overflow"))?;
            if bank_net != total_book_with_residual {
                let unexplained_delta = bank_net
                    .checked_sub(total_book_with_residual)
                    .ok_or(ReconciliationError::Overflow("unexplained cash delta"))?;
                return Err(ReconciliationError::UnexplainedResidual {
                    bank_net_mantissa: bank_net,
                    book_net_mantissa: total_book_with_residual,
                    unexplained_delta,
                });
            }
        }

        self.oid()
    }

    /// Generic card replay verifies the policy's choice. For a pinned card
    /// that choice is the fallback *action*; its cash leg is the lowest
    /// recorded reference-compatible ordinal. Bind that decision and its
    /// analytic features to the identified source leg before clearing it.
    fn verify_single_selection(
        &self,
        line: &BankStatementLine,
        leg: Option<&BookCandidateEntry>,
    ) -> Result<(), ReconciliationError> {
        let card = &self.decision_card;
        let feature = |ordinal: u64, field: &str| {
            let name = format!("cand.{ordinal}.{field}");
            let index = card.features.partition_point(|f| f.name < name);
            let value = card
                .features
                .get(index)
                .filter(|f| f.name == name && !f.advisory);
            if card
                .features
                .get(index.saturating_add(1))
                .is_some_and(|f| f.name == name)
            {
                return Err(ReconciliationError::InvalidField(
                    "duplicate bank candidate feature",
                ));
            }
            value
                .map(|f| f.value)
                .ok_or(ReconciliationError::InvalidField(
                    "missing bank candidate feature",
                ))
        };
        let reference = normalize_reference(&line.reference);
        let expected = if card.used_fallback() {
            let mut winner = None;
            for candidate in &card.candidates {
                let ordinal = u64::try_from(candidate.parameter)
                    .map_err(|_| ReconciliationError::InvalidField("bank candidate ordinal"))?;
                if candidate.action != "match_entry_ordinal" {
                    return Err(ReconciliationError::InvalidField("bank candidate action"));
                }
                if reference.is_empty() || feature(ordinal, "ref_exact")? == 1 {
                    winner = Some(winner.map_or(ordinal, |prior: u64| prior.min(ordinal)));
                }
            }
            winner
        } else {
            if card.chosen.action != "match_entry_ordinal" {
                return Err(ReconciliationError::InvalidField("bank candidate action"));
            }
            Some(
                u64::try_from(card.chosen.parameter)
                    .map_err(|_| ReconciliationError::InvalidField("bank candidate ordinal"))?,
            )
        };
        if expected != leg.map(|entry| entry.entry_ordinal) {
            return Err(ReconciliationError::InvalidField(
                "bank match decision winner",
            ));
        }
        if let Some(leg) = leg {
            let ordinal = leg.entry_ordinal;
            let ref_exact =
                !reference.is_empty() && normalize_reference(&leg.reference) == reference;
            let party = normalize_counterparty(&line.counterparty);
            let cp_exact = !party.is_empty() && normalize_counterparty(&leg.counterparty) == party;
            let days = (i64::from(line.booking_date.0) - i64::from(leg.effective_date.0)).abs();
            if feature(ordinal, "ref_exact")? != i128::from(ref_exact)
                || feature(ordinal, "cp_exact")? != i128::from(cp_exact)
                || feature(ordinal, "date_delta_days")? != i128::from(days)
            {
                return Err(ReconciliationError::InvalidField(
                    "bank match source features",
                ));
            }
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ReconciliationError> {
        let card_bytes = self.decision_card.canonical_bytes()?;
        let mut w = Writer::with_capacity(128 + card_bytes.len());
        w.bytes(RECON_MATCH_DOMAIN)
            .list(&self.bank_line_ids, |w, oid| {
                w.fixed(&oid.0);
            })
            .list(&self.book_entry_refs, |w, eref| {
                w.u128(eref.vid.0).fixed(&eref.entry_digest);
            })
            .opt(self.matched_entry_ordinal.as_ref(), |w, ord| {
                w.u64(*ord);
            })
            .opt(self.residual.as_ref(), |w, res| {
                w.u128(res.residual_entry_ref.vid.0)
                    .fixed(&res.residual_entry_ref.entry_digest)
                    .i128(res.signed_cash_delta)
                    .str(&res.law_id);
            })
            .bytes(&card_bytes)
            .u128(self.principal.0)
            .opt(self.supersedes_match_id.as_ref(), |w, oid| {
                w.fixed(&oid.0);
            });
        Ok(w.finish()?)
    }

    pub fn oid(&self) -> Result<Oid, ReconciliationError> {
        let bytes = self.canonical_bytes()?;
        Ok(Oid(domain_digest(RECON_MATCH_DOMAIN, &[&bytes])))
    }
}

/// Verify that a proposed match does not alter any committed [`BookCandidateEntry`] amount.
pub fn verify_match_preserves_committed_amounts(
    entry: &BookCandidateEntry,
    proposed_amount: Amount,
    card: &DecisionCard,
) -> Result<(), ReconciliationError> {
    if !amounts_preserved(&[entry.amount], &[proposed_amount], card) {
        return Err(ReconciliationError::AmountModified {
            entry_ref: Box::new(entry.entry_ref),
            committed: entry.amount,
            proposed: proposed_amount,
        });
    }
    Ok(())
}

/// Exact amount, direction and date law shared by matching and review diagnostics.
fn exact_cash_candidate(
    line: &BankStatementLine,
    entry: &BookCandidateEntry,
    max_date_window_days: i32,
) -> Result<Option<i64>, ReconciliationError> {
    if entry.amount.unit != line.amount.unit {
        return Err(ReconciliationError::UnitMismatch {
            expected: line.amount.unit,
            actual: entry.amount.unit,
        });
    }
    // Bank credits increase cash; book debits increase cash. Compare the
    // original nonnegative magnitudes directly, avoiding sign overflow.
    if entry.amount.mantissa != line.amount.mantissa || entry.side == line.side {
        return Ok(None);
    }
    let days = (i64::from(line.booking_date.0) - i64::from(entry.effective_date.0)).abs();
    Ok((days <= i64::from(max_date_window_days)).then_some(days))
}

/// Whether a cash leg is eligible under the pinned amount/date/reference law,
/// before any other statement line consumes it. This does not choose or
/// confirm a match; callers use it to expose ties and competing bank lines.
pub fn pinned_bank_candidate(
    line: &BankStatementLine,
    entry: &BookCandidateEntry,
    max_date_window_days: i32,
) -> Result<bool, ReconciliationError> {
    if exact_cash_candidate(line, entry, max_date_window_days)?.is_none() {
        return Ok(false);
    }
    let reference = normalize_reference(&line.reference);
    Ok(reference.is_empty() || reference == normalize_reference(&entry.reference))
}

type DatedCandidates = BTreeSet<(i32, usize)>;

#[derive(Default)]
struct CashCandidates {
    all: DatedCandidates,
    references: BTreeMap<String, DatedCandidates>,
    counterparties: BTreeMap<String, DatedCandidates>,
}

/// A request-local index of unconsumed cash legs. The final join is ordered by
/// input position, not by the index keys: candidate/feature order is part of
/// the replayable decision card, including when ordinals repeat.
#[derive(Default)]
struct CashCandidateIndex {
    amounts: BTreeMap<(i128, u8), CashCandidates>,
    units: BTreeMap<UnitId, BTreeSet<usize>>,
    ordinals: BTreeMap<u64, Vec<usize>>,
    references: Vec<String>,
    counterparties: Vec<String>,
    #[cfg(test)]
    range_visits: usize,
}

impl CashCandidateIndex {
    fn new(entries: &[BookCandidateEntry]) -> Self {
        let mut index = Self::default();
        for (position, entry) in entries.iter().enumerate() {
            let reference = normalize_reference(&entry.reference);
            let counterparty = normalize_counterparty(&entry.counterparty);
            let dated = (entry.effective_date.0, position);
            let group = index
                .amounts
                .entry((entry.amount.mantissa, entry.side as u8))
                .or_default();
            group.all.insert(dated);
            group
                .references
                .entry(reference.clone())
                .or_default()
                .insert(dated);
            if !counterparty.is_empty() {
                group
                    .counterparties
                    .entry(counterparty.clone())
                    .or_default()
                    .insert(dated);
            }
            index
                .units
                .entry(entry.amount.unit)
                .or_default()
                .insert(position);
            index
                .ordinals
                .entry(entry.entry_ordinal)
                .or_default()
                .push(position);
            index.references.push(reference);
            index.counterparties.push(counterparty);
        }
        index
    }

    fn select(
        &mut self,
        line: &BankStatementLine,
        reference: &str,
        counterparty: &str,
        window: i32,
    ) -> Result<BTreeSet<usize>, ReconciliationError> {
        // The literal matcher diagnoses the first unconsumed foreign-unit
        // entry even when its amount/direction/date would not match. Preserve
        // that error and its input order before pruning any candidates.
        if let Some((_, actual)) = self
            .units
            .iter()
            .filter(|(unit, _)| **unit != line.amount.unit)
            .filter_map(|(unit, positions)| positions.first().map(|position| (*position, *unit)))
            .min_by_key(|(position, _)| *position)
        {
            return Err(ReconciliationError::UnitMismatch {
                expected: line.amount.unit,
                actual,
            });
        }
        let mut selected = BTreeSet::new();
        if window < 0 {
            return Ok(selected);
        }
        let side = match line.side {
            Side::Debit => Side::Credit,
            Side::Credit => Side::Debit,
        };
        let Some(group) = self.amounts.get(&(line.amount.mantissa, side as u8)) else {
            return Ok(selected);
        };
        let from = line.booking_date.0.saturating_sub(window);
        let through = line.booking_date.0.saturating_add(window);
        let mut extend = |candidates: &DatedCandidates| {
            for (_, position) in candidates.range((from, 0)..=(through, usize::MAX)) {
                #[cfg(test)]
                {
                    self.range_visits += 1;
                }
                selected.insert(*position);
            }
        };
        if reference.is_empty() {
            extend(&group.all);
        } else {
            if let Some(candidates) = group.references.get(reference) {
                extend(candidates);
            }
            if !counterparty.is_empty()
                && let Some(candidates) = group.counterparties.get(counterparty)
            {
                extend(candidates);
            }
        }
        Ok(selected)
    }

    fn consume(&mut self, ordinal: u64, entries: &[BookCandidateEntry]) {
        let Some(positions) = self.ordinals.remove(&ordinal) else {
            return;
        };
        // Consumption is by ordinal in the original law, not by identity or
        // position. Remove every alias so later lines never rescan spent legs.
        for position in positions {
            let entry = &entries[position];
            let dated = (entry.effective_date.0, position);
            if let Some(group) = self
                .amounts
                .get_mut(&(entry.amount.mantissa, entry.side as u8))
            {
                group.all.remove(&dated);
                if let Some(candidates) = group.references.get_mut(&self.references[position]) {
                    candidates.remove(&dated);
                }
                if let Some(candidates) =
                    group.counterparties.get_mut(&self.counterparties[position])
                {
                    candidates.remove(&dated);
                }
            }
            if let Some(positions) = self.units.get_mut(&entry.amount.unit) {
                positions.remove(&position);
                if positions.is_empty() {
                    self.units.remove(&entry.amount.unit);
                }
            }
        }
    }
}

/// Run the Teller candidate generator and adaptive [`DecisionCard`] matcher
/// over `bank_lines` and `book_entries`.
///
/// Under the pinned deterministic fallback (`config.pinned_fallback_only == true`
/// or when the policy epoch / interval forces fallback), matches require:
/// 1. Exact signed cash delta equality (`bank_line.signed_cash_delta() == entry.signed_cash_delta()`).
/// 2. `|booking_date - effective_date| <= config.max_date_window_days`.
/// 3. Exact normalized reference equality (whenever `bank_line.reference` is non-empty).
/// 4. Deterministic tie-break by lowest `entry_ordinal`.
///
/// Candidates are indexed once by amount, direction, normalized reference and
/// counterparty, with ordered date ranges. Only eligible unconsumed candidates
/// enter each line's decision card. Work is O(E log E + B log E + K log E),
/// excluding text normalization and card encoding, for E cash legs, B lines and
/// K emitted candidate occurrences. An ambiguous request can itself require
/// quadratic card output; unrelated ledger entries do not multiply the work.
pub fn match_bank_lines(
    bank_lines: &[BankStatementLine],
    book_entries: &[BookCandidateEntry],
    config: &MatcherConfig,
    principal: VId,
) -> Result<Vec<ReconciliationMatch>, ReconciliationError> {
    if bank_lines.is_empty() {
        return Ok(Vec::new());
    }
    let mut index = CashCandidateIndex::new(book_entries);
    let mut out = Vec::with_capacity(bank_lines.len());
    for line in bank_lines {
        let line_oid = line.oid()?;
        let norm_ref = normalize_reference(&line.reference);
        let norm_cp = normalize_counterparty(&line.counterparty);
        let selected = index.select(line, &norm_ref, &norm_cp, config.max_date_window_days)?;
        let proposal = match_line(
            line,
            line_oid,
            &norm_ref,
            &norm_cp,
            selected.into_iter().map(|position| &book_entries[position]),
            config,
            principal,
        )?;
        if let Some(ordinal) = proposal.matched_entry_ordinal {
            index.consume(ordinal, book_entries);
        }
        out.push(proposal);
    }
    Ok(out)
}

/// Review an isolated ambiguity using the original, unoccupied cash legs
/// in card order. The caller rules out competition from other lines. Replay
/// the pinned proposal before considering the analytic decision. Neither
/// the ordinal tie-break nor a counterparty bonus justifies a date hint.
pub fn suggest_closest_bank_leg(
    line: &BankStatementLine,
    pinned: &ReconciliationMatch,
    choices: &[&BookCandidateEntry],
    enforced_policy_epoch: [u8; 32],
    max_date_window_days: i32,
) -> Result<Option<ReconciliationMatch>, ReconciliationError> {
    if choices.len() < 2 {
        return Ok(None);
    }
    let mut previous = None;
    for entry in choices {
        if previous.is_some_and(|ordinal| ordinal >= entry.entry_ordinal)
            || !pinned_bank_candidate(line, entry, max_date_window_days)?
        {
            return Err(ReconciliationError::InvalidField("pinned cash leg"));
        }
        previous = Some(entry.entry_ordinal);
    }
    let oid = line.oid()?;
    let reference = normalize_reference(&line.reference);
    let party = normalize_counterparty(&line.counterparty);
    let replay = |pinned_fallback_only| {
        match_line(
            line,
            oid,
            &reference,
            &party,
            choices.iter().copied(),
            &MatcherConfig {
                policy_epoch: Some(enforced_policy_epoch),
                enforced_policy_epoch,
                max_date_window_days,
                pinned_fallback_only,
                advisory_learned_scores_bps: BTreeMap::new(),
            },
            pinned.principal,
        )
    };
    if replay(true)? != *pinned {
        return Err(ReconciliationError::InvalidField("pinned bank proposal"));
    }
    let distance =
        |entry: &BookCandidateEntry| line.booking_date.0.abs_diff(entry.effective_date.0);
    let Some(nearest) = choices.iter().min_by_key(|entry| distance(entry)) else {
        return Ok(None);
    };
    if choices.iter().any(|entry| {
        entry.entry_ordinal != nearest.entry_ordinal && distance(entry) == distance(nearest)
    }) {
        return Ok(None);
    }
    let ranked = replay(false)?;
    Ok((!ranked.decision_card.used_fallback()
        && ranked.matched_entry_ordinal == Some(nearest.entry_ordinal))
    .then_some(ranked))
}

fn match_line<'a>(
    line: &BankStatementLine,
    line_oid: Oid,
    norm_ref: &str,
    norm_cp: &str,
    entries: impl IntoIterator<Item = &'a BookCandidateEntry>,
    config: &MatcherConfig,
    principal: VId,
) -> Result<ReconciliationMatch, ReconciliationError> {
    let mut candidates = Vec::new();
    let mut features = Vec::new();
    let mut fallback_winner: Option<&BookCandidateEntry> = None;
    let mut adaptive_by_ordinal: BTreeMap<i128, &BookCandidateEntry> = BTreeMap::new();

    for entry in entries {
        let Some(day_delta) = exact_cash_candidate(line, entry, config.max_date_window_days)?
        else {
            continue;
        };

        let entry_ref_norm = normalize_reference(&entry.reference);
        let ref_exact = !norm_ref.is_empty() && norm_ref == entry_ref_norm;
        let ref_compatible = norm_ref.is_empty() || ref_exact;
        let cp_exact =
            !norm_cp.is_empty() && norm_cp == normalize_counterparty(&entry.counterparty);

        if ref_compatible {
            match fallback_winner {
                None => fallback_winner = Some(entry),
                Some(prev) if entry.entry_ordinal < prev.entry_ordinal => {
                    fallback_winner = Some(entry);
                }
                _ => {}
            }
        }

        // Analytic score: higher for exact reference + closer date + counterparty match,
        // with deterministic tie-breaking favoring lower entry_ordinal.
        let mut analytic_score: i128 = 1_000 - i128::from(day_delta) * 10;
        if ref_exact {
            analytic_score += 500;
        }
        if cp_exact {
            analytic_score += 200;
        }
        // Subtract entry_ordinal slightly so lower ordinal wins ties deterministically.
        let tie_adjusted_score = analytic_score
            .saturating_mul(1_000_000)
            .saturating_sub(i128::from(entry.entry_ordinal));

        if ref_compatible || cp_exact {
            let ord_param = i128::from(entry.entry_ordinal);
            candidates.push(DecisionCandidate {
                action: "match_entry_ordinal".to_string(),
                parameter: ord_param,
                analytic_score: tie_adjusted_score.max(1),
            });
            adaptive_by_ordinal.insert(ord_param, entry);

            features.push(DecisionFeature {
                name: format!("cand.{}.date_delta_days", entry.entry_ordinal),
                value: i128::from(day_delta),
                advisory: false,
            });
            features.push(DecisionFeature {
                name: format!("cand.{}.ref_exact", entry.entry_ordinal),
                value: i128::from(u8::from(ref_exact)),
                advisory: false,
            });
            features.push(DecisionFeature {
                name: format!("cand.{}.cp_exact", entry.entry_ordinal),
                value: i128::from(u8::from(cp_exact)),
                advisory: false,
            });
            if let Some(&learned_bps) = config
                .advisory_learned_scores_bps
                .get(&(line_oid, entry.entry_ordinal))
            {
                features.push(DecisionFeature {
                    name: format!("cand.{}.learned_similarity_bps", entry.entry_ordinal),
                    value: learned_bps,
                    advisory: true,
                });
            }
        }
    }

    let effective_epoch = if config.pinned_fallback_only {
        None
    } else {
        config.policy_epoch
    };
    let interval = if config.pinned_fallback_only || candidates.is_empty() {
        BenefitInterval {
            lower_bps: 0,
            upper_bps: 2_000,
        }
    } else {
        BenefitInterval {
            lower_bps: 250,
            upper_bps: 750,
        }
    };

    let card = decide_bank_match(
        effective_epoch,
        config.enforced_policy_epoch,
        line_oid.0,
        candidates,
        features,
        interval,
    );
    card.validate_fallback()?;
    card.verify_replay(config.enforced_policy_epoch)?;

    let chosen_entry = if card.used_fallback() {
        fallback_winner
    } else {
        adaptive_by_ordinal
            .get(&card.chosen.parameter)
            .copied()
            .or(fallback_winner)
    };

    let (book_entry_refs, matched_entry_ordinal) = match chosen_entry {
        Some(entry) => (vec![entry.entry_ref], Some(entry.entry_ordinal)),
        None => (Vec::new(), None),
    };

    Ok(ReconciliationMatch {
        bank_line_ids: vec![line_oid],
        book_entry_refs,
        matched_entry_ordinal,
        residual: None,
        decision_card: card,
        principal,
        supersedes_match_id: None,
    })
}

/// The three exact shapes admitted by `PersonSelected` v1 (`fa-r8zg.34`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonSelectedShape {
    /// One bank line matched to one full ledger leg.
    OneToOne,
    /// One bank line matched to several ledger legs (e.g. a batch deposit).
    OneToManyBatch,
    /// Several bank lines matched to stated parts of one ledger leg (split payment).
    ManyToOneSplit,
}

/// One bank statement line committed inside a `PersonSelected` match proposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonSelectedBankLine {
    pub line_id: Oid,
    pub bank_text: String,
    pub booking_date: DateDay,
    pub amount: Amount,
    pub side: Side,
}

impl PersonSelectedBankLine {
    pub fn from_line(line: &BankStatementLine) -> Result<Self, ReconciliationError> {
        let bank_text = if line.counterparty.trim().is_empty() {
            line.reference.clone()
        } else if line.reference.trim().is_empty() {
            line.counterparty.clone()
        } else {
            format!("{} | {}", line.counterparty.trim(), line.reference.trim())
        };
        Ok(Self {
            line_id: line.oid()?,
            bank_text,
            booking_date: line.booking_date,
            amount: line.amount,
            side: line.side,
        })
    }

    #[must_use]
    pub const fn signed_cash_delta(&self) -> i128 {
        match self.side {
            Side::Credit => self.amount.mantissa,
            Side::Debit => -self.amount.mantissa,
        }
    }
}

/// One ledger leg (or exact stated part of a leg) inside a `PersonSelected`
/// match proposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonSelectedLedgerLeg {
    pub entry_ref: EntryRef,
    pub leg_ordinal: u16,
    pub entry_ordinal: u64,
    pub ledger_text: String,
    pub effective_date: DateDay,
    pub date_delta_days: i64,
    pub leg_amount: Amount,
    pub matched_amount: Amount,
    pub side: Side,
}

impl PersonSelectedLedgerLeg {
    #[must_use]
    pub fn from_candidate(
        entry: &BookCandidateEntry,
        leg_ordinal: u16,
        booking_date: DateDay,
        matched_mantissa: Option<i128>,
    ) -> Self {
        let ledger_text = if entry.counterparty.trim().is_empty() {
            entry.reference.clone()
        } else if entry.reference.trim().is_empty() {
            entry.counterparty.clone()
        } else {
            format!("{} | {}", entry.counterparty.trim(), entry.reference.trim())
        };
        let matched = matched_mantissa.unwrap_or(entry.amount.mantissa);
        let date_delta_days = i64::from(booking_date.0) - i64::from(entry.effective_date.0);
        Self {
            entry_ref: entry.entry_ref,
            leg_ordinal,
            entry_ordinal: entry.entry_ordinal,
            ledger_text,
            effective_date: entry.effective_date,
            date_delta_days,
            leg_amount: entry.amount,
            matched_amount: Amount::new(entry.amount.unit, matched),
            side: entry.side,
        }
    }

    #[must_use]
    pub const fn signed_cash_delta(&self) -> i128 {
        match self.side {
            Side::Debit => self.matched_amount.mantissa,
            Side::Credit => -self.matched_amount.mantissa,
        }
    }
}

/// Second bank-match law `PersonSelected` v1 (`fa-r8zg.34`): binds one or more
/// bank lines and one or more ledger legs with exact zero-tolerance sums, both
/// original texts, dates and day deltas, proposer identity, and explicit reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonSelectedMatch {
    pub law_version: u16,
    /// The retained import whose lines these are. A line's id is the same in
    /// every import of its statement; the account it moves is not.
    pub bank_import: Oid,
    pub bank_lines: Vec<PersonSelectedBankLine>,
    pub ledger_legs: Vec<PersonSelectedLedgerLeg>,
    pub proposer: VId,
    pub reason: String,
}

impl PersonSelectedMatch {
    /// Identify which of the three admitted shapes this selection has.
    pub fn shape(&self) -> Result<PersonSelectedShape, ReconciliationError> {
        match (self.bank_lines.len(), self.ledger_legs.len()) {
            (1, 1) => Ok(PersonSelectedShape::OneToOne),
            (1, n) if n >= 2 => Ok(PersonSelectedShape::OneToManyBatch),
            (n, 1) if n >= 2 => Ok(PersonSelectedShape::ManyToOneSplit),
            (0, _) => Err(ReconciliationError::InvalidField("bank_lines")),
            (_, 0) => Err(ReconciliationError::InvalidField("ledger_legs")),
            _ => Err(ReconciliationError::InvalidField(
                "person-selected match must be 1:1, 1:N batch, or N:1 split",
            )),
        }
    }

    /// Validate law version, shape, unit homogeneity, positive bounds, exact
    /// zero-tolerance sum, uniqueness, and non-empty reason; returns canonical OID.
    pub fn validate(&self) -> Result<Oid, ReconciliationError> {
        if self.law_version != PERSON_SELECTED_LAW_VERSION {
            return Err(ReconciliationError::InvalidField(
                "unsupported PersonSelected law version",
            ));
        }
        if self.reason.trim().is_empty() || self.reason.len() > 1024 {
            return Err(ReconciliationError::InvalidField("reason"));
        }
        let shape = self.shape()?;
        let unit = self.bank_lines[0].amount.unit;
        let mut seen_lines: BTreeSet<Oid> = BTreeSet::new();
        let mut bank_net: i128 = 0;
        for line in &self.bank_lines {
            if !seen_lines.insert(line.line_id) {
                return Err(ReconciliationError::InvalidField("duplicate bank line_id"));
            }
            if line.amount.unit != unit {
                return Err(ReconciliationError::UnitMismatch {
                    expected: unit,
                    actual: line.amount.unit,
                });
            }
            if line.amount.mantissa <= 0 {
                return Err(ReconciliationError::InvalidField("bank line amount"));
            }
            bank_net = bank_net
                .checked_add(line.signed_cash_delta())
                .ok_or(ReconciliationError::Overflow("bank line net"))?;
        }

        let mut seen_legs: BTreeSet<(EntryRef, u16)> = BTreeSet::new();
        let mut book_net: i128 = 0;
        for leg in &self.ledger_legs {
            if !seen_legs.insert((leg.entry_ref, leg.leg_ordinal)) {
                return Err(ReconciliationError::InvalidField(
                    "duplicate ledger leg reference",
                ));
            }
            if leg.leg_amount.unit != unit {
                return Err(ReconciliationError::UnitMismatch {
                    expected: unit,
                    actual: leg.leg_amount.unit,
                });
            }
            if leg.matched_amount.unit != unit {
                return Err(ReconciliationError::UnitMismatch {
                    expected: unit,
                    actual: leg.matched_amount.unit,
                });
            }
            if leg.leg_amount.mantissa <= 0
                || leg.matched_amount.mantissa <= 0
                || leg.matched_amount.mantissa > leg.leg_amount.mantissa
            {
                return Err(ReconciliationError::InvalidField("matched_amount"));
            }
            // Each line of a split payment takes its own part of the leg, so a
            // line that runs the other way has no part to take.
            if shape == PersonSelectedShape::ManyToOneSplit
                && self.bank_lines.iter().any(|line| line.side == leg.side)
            {
                return Err(ReconciliationError::InvalidField(
                    "every bank line of a split payment must run in its leg's direction",
                ));
            }
            book_net = book_net
                .checked_add(leg.signed_cash_delta())
                .ok_or(ReconciliationError::Overflow("book leg net"))?;
        }

        if bank_net != book_net {
            let unexplained_delta = bank_net
                .checked_sub(book_net)
                .ok_or(ReconciliationError::Overflow("unexplained cash delta"))?;
            return Err(ReconciliationError::UnexplainedResidual {
                bank_net_mantissa: bank_net,
                book_net_mantissa: book_net,
                unexplained_delta,
            });
        }
        self.oid()
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ReconciliationError> {
        let mut w = Writer::with_capacity(256);
        w.bytes(PERSON_SELECTED_DOMAIN)
            .u16(self.law_version)
            .fixed(&self.bank_import.0)
            .list(&self.bank_lines, |w, line| {
                w.fixed(&line.line_id.0)
                    .str(&line.bank_text)
                    .i32(line.booking_date.0)
                    .u32(line.amount.unit.0)
                    .i128(line.amount.mantissa)
                    .u8(line.side as u8);
            })
            .list(&self.ledger_legs, |w, leg| {
                w.u128(leg.entry_ref.vid.0)
                    .fixed(&leg.entry_ref.entry_digest)
                    .u16(leg.leg_ordinal)
                    .u64(leg.entry_ordinal)
                    .str(&leg.ledger_text)
                    .i32(leg.effective_date.0)
                    .i64(leg.date_delta_days)
                    .u32(leg.leg_amount.unit.0)
                    .i128(leg.leg_amount.mantissa)
                    .u32(leg.matched_amount.unit.0)
                    .i128(leg.matched_amount.mantissa)
                    .u8(leg.side as u8);
            })
            .u128(self.proposer.0)
            .str(&self.reason);
        Ok(w.finish()?)
    }

    pub fn oid(&self) -> Result<Oid, ReconciliationError> {
        let bytes = self.canonical_bytes()?;
        Ok(Oid(domain_digest(PERSON_SELECTED_DOMAIN, &[&bytes])))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ReconciliationError> {
        let mut r = Reader::new(bytes);
        if r.bytes(64, "person_selected.domain")? != PERSON_SELECTED_DOMAIN {
            return Err(ReconciliationError::Decode(
                r.invalid("person_selected.domain"),
            ));
        }
        let law_version = r.u16("person_selected.law_version")?;
        let bank_import = Oid(r.fixed("person_selected.bank_import")?);
        let bank_count = r.count(256, "person_selected.bank_lines")?;
        let mut bank_lines = Vec::with_capacity(bank_count);
        for _ in 0..bank_count {
            let line_id = Oid(r.fixed("person_selected.line_id")?);
            let bank_text = r
                .str(MAX_SELECTED_TEXT_BYTES, "person_selected.bank_text")?
                .to_string();
            let booking_date = DateDay(r.i32("person_selected.booking_date")?);
            let unit = UnitId(r.u32("person_selected.bank_unit")?);
            let mantissa = r.i128("person_selected.bank_mantissa")?;
            let side = match r.u8("person_selected.bank_side")? {
                0 => Side::Debit,
                1 => Side::Credit,
                _ => {
                    return Err(ReconciliationError::Decode(
                        r.invalid("person_selected.bank_side"),
                    ));
                }
            };
            bank_lines.push(PersonSelectedBankLine {
                line_id,
                bank_text,
                booking_date,
                amount: Amount::new(unit, mantissa),
                side,
            });
        }
        let leg_count = r.count(256, "person_selected.ledger_legs")?;
        let mut ledger_legs = Vec::with_capacity(leg_count);
        for _ in 0..leg_count {
            let vid = VId(r.u128("person_selected.entry_vid")?);
            let digest = r.fixed("person_selected.entry_digest")?;
            let leg_ordinal = r.u16("person_selected.leg_ordinal")?;
            let entry_ordinal = r.u64("person_selected.entry_ordinal")?;
            let ledger_text = r
                .str(MAX_SELECTED_TEXT_BYTES, "person_selected.ledger_text")?
                .to_string();
            let effective_date = DateDay(r.i32("person_selected.effective_date")?);
            let date_delta_days = r.i64("person_selected.date_delta_days")?;
            let leg_unit = UnitId(r.u32("person_selected.leg_unit")?);
            let leg_mantissa = r.i128("person_selected.leg_mantissa")?;
            let matched_unit = UnitId(r.u32("person_selected.matched_unit")?);
            let matched_mantissa = r.i128("person_selected.matched_mantissa")?;
            let side = match r.u8("person_selected.leg_side")? {
                0 => Side::Debit,
                1 => Side::Credit,
                _ => {
                    return Err(ReconciliationError::Decode(
                        r.invalid("person_selected.leg_side"),
                    ));
                }
            };
            ledger_legs.push(PersonSelectedLedgerLeg {
                entry_ref: EntryRef {
                    vid,
                    entry_digest: digest,
                },
                leg_ordinal,
                entry_ordinal,
                ledger_text,
                effective_date,
                date_delta_days,
                leg_amount: Amount::new(leg_unit, leg_mantissa),
                matched_amount: Amount::new(matched_unit, matched_mantissa),
                side,
            });
        }
        let proposer = VId(r.u128("person_selected.proposer")?);
        let reason = r.str(1024, "person_selected.reason")?.to_string();
        r.finish()?;
        Ok(Self {
            law_version,
            bank_import,
            bank_lines,
            ledger_legs,
            proposer,
            reason,
        })
    }
}

/// Tracks claimed bank lines and cumulative claimed amounts on ledger legs
/// across all three `PersonSelected` shapes so no bank line, ledger leg, or
/// portion of a leg can ever be matched twice (`fa-r8zg.34`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LedgerLegClaimTracker {
    claimed_bank_lines: BTreeSet<Oid>,
    claimed_leg_amounts: BTreeMap<(EntryRef, u16), i128>,
}

impl LedgerLegClaimTracker {
    /// Admit `selection` if every bank line is unclaimed and every ledger leg
    /// has sufficient remaining unmatched capacity.
    pub fn apply(&mut self, selection: &PersonSelectedMatch) -> Result<Oid, ReconciliationError> {
        let oid = selection.validate()?;
        for line in &selection.bank_lines {
            if self.claimed_bank_lines.contains(&line.line_id) {
                return Err(ReconciliationError::InvalidField(
                    "bank line is already matched",
                ));
            }
        }
        let mut next_totals: Vec<((EntryRef, u16), i128)> =
            Vec::with_capacity(selection.ledger_legs.len());
        for leg in &selection.ledger_legs {
            let key = (leg.entry_ref, leg.leg_ordinal);
            let prior = self.claimed_leg_amounts.get(&key).copied().unwrap_or(0);
            let total = prior
                .checked_add(leg.matched_amount.mantissa)
                .ok_or(ReconciliationError::Overflow("claimed leg total"))?;
            if total > leg.leg_amount.mantissa {
                return Err(ReconciliationError::InvalidField(
                    "ledger leg or part of a leg is already matched",
                ));
            }
            next_totals.push((key, total));
        }
        for line in &selection.bank_lines {
            self.claimed_bank_lines.insert(line.line_id);
        }
        for (key, total) in next_totals {
            self.claimed_leg_amounts.insert(key, total);
        }
        Ok(oid)
    }

    #[must_use]
    pub fn remaining_leg_mantissa(
        &self,
        entry_ref: EntryRef,
        leg_ordinal: u16,
        leg_amount: i128,
    ) -> i128 {
        let used = self
            .claimed_leg_amounts
            .get(&(entry_ref, leg_ordinal))
            .copied()
            .unwrap_or(0);
        leg_amount.saturating_sub(used)
    }
}

/// An open ledger leg with the exact same amount as an unmatched bank line
/// inside the date window, plus why the automatic exact law did not match it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NearMissCandidate {
    pub entry_ordinal: u64,
    pub entry_ref: EntryRef,
    pub date_delta_days: i64,
    pub bank_reference: String,
    pub ledger_reference: String,
    pub rejection_reason: String,
}

/// Exact multi-leg subset-sum outcome for an unmatched bank line (`fa-r8zg.34`).
/// A combination is offered (`Unique`) **only** when exactly one fits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CombinationSearchOutcome {
    None,
    Unique {
        entry_ordinals: Vec<u64>,
    },
    Ambiguous {
        total_count: u64,
        first_three: Vec<Vec<u64>>,
    },
    TooManyCandidates {
        count: usize,
        limit: usize,
    },
}

/// Advisory review diagnostics for an unmatched bank line (never automatic).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankLineSuggestions {
    pub exact_amount_near_misses: Vec<NearMissCandidate>,
    pub combinations: CombinationSearchOutcome,
}

/// Suggest exact-amount near misses and exact multi-leg batch combinations for
/// an unmatched `line` within `max_date_window_days` (`fa-r8zg.34`).
///
/// Multi-leg combinations (`len >= 2`) use Horowitz & Sahni (1974) meet-in-the-middle
/// exact subset-sum counting for up to `max_combination_candidates` eligible
/// legs, and never more than `MAX_COMBINATION_CANDIDATES` (40): the work doubles
/// with every second leg, so a caller with many lines sets a lower limit. It
/// returns `Unique` only when the total exact count is 1, `Ambiguous` with the
/// total count and first 3 combinations when >= 2, and `TooManyCandidates`
/// above the limit so the caller can narrow the date window.
pub fn suggest_matches_for_unmatched_line(
    line: &BankStatementLine,
    open_entries: &[BookCandidateEntry],
    max_date_window_days: i32,
    max_combination_candidates: usize,
) -> Result<BankLineSuggestions, ReconciliationError> {
    if line.amount.mantissa <= 0 {
        return Err(ReconciliationError::InvalidField("bank line amount"));
    }
    let target = line.amount.mantissa;
    let line_ref_norm = normalize_reference(&line.reference);

    let mut exact_amount_near_misses = Vec::new();
    let mut eligible_for_combo: Vec<&BookCandidateEntry> = Vec::new();

    for entry in open_entries {
        if entry.amount.unit != line.amount.unit || entry.side == line.side {
            continue;
        }
        if entry.amount.mantissa <= 0 {
            continue;
        }
        let delta = i64::from(line.booking_date.0) - i64::from(entry.effective_date.0);
        if delta.abs() > i64::from(max_date_window_days) {
            continue;
        }
        if entry.amount.mantissa == target {
            let entry_ref_norm = normalize_reference(&entry.reference);
            let reason = if !line_ref_norm.is_empty() && line_ref_norm != entry_ref_norm {
                format!(
                    "reference differs: bank `{}` vs ledger `{}`",
                    line.reference.trim(),
                    entry.reference.trim()
                )
            } else {
                "not uniquely selected by exact law".to_string()
            };
            exact_amount_near_misses.push(NearMissCandidate {
                entry_ordinal: entry.entry_ordinal,
                entry_ref: entry.entry_ref,
                date_delta_days: delta,
                bank_reference: line.reference.clone(),
                ledger_reference: entry.reference.clone(),
                rejection_reason: reason,
            });
        } else if entry.amount.mantissa < target {
            eligible_for_combo.push(entry);
        }
    }
    exact_amount_near_misses.sort_by_key(|c| c.entry_ordinal);
    eligible_for_combo.sort_by_key(|e| e.entry_ordinal);

    let limit = max_combination_candidates.min(MAX_COMBINATION_CANDIDATES);
    let combinations = find_exact_combinations(target, &eligible_for_combo, limit);
    Ok(BankLineSuggestions {
        exact_amount_near_misses,
        combinations,
    })
}

/// Horowitz & Sahni (1974) meet-in-the-middle exact subset-sum counter over
/// `entries` (sorted by `entry_ordinal`), counting subsets of size >= 2 whose
/// positive mantissas sum strictly to `target`.
fn find_exact_combinations(
    target: i128,
    entries: &[&BookCandidateEntry],
    limit: usize,
) -> CombinationSearchOutcome {
    let n = entries.len();
    if n < 2 {
        return CombinationSearchOutcome::None;
    }
    if n > limit {
        return CombinationSearchOutcome::TooManyCandidates { count: n, limit };
    }
    let amounts: Vec<i128> = entries.iter().map(|e| e.amount.mantissa).collect();
    let ordinals: Vec<u64> = entries.iter().map(|e| e.entry_ordinal).collect();
    let mid = n / 2;

    // Enumerate half subsets with early pruning whenever partial sum > target.
    fn enumerate_half(
        amounts: &[i128],
        target: i128,
        idx: usize,
        sum: i128,
        mask: u32,
        count_bits: u8,
        out: &mut Vec<(i128, u32, u8)>,
    ) {
        if idx == amounts.len() {
            out.push((sum, mask, count_bits));
            return;
        }
        enumerate_half(amounts, target, idx + 1, sum, mask, count_bits, out);
        if let Some(next_sum) = sum.checked_add(amounts[idx])
            && next_sum <= target
        {
            enumerate_half(
                amounts,
                target,
                idx + 1,
                next_sum,
                mask | (1u32 << idx),
                count_bits + 1,
                out,
            );
        }
    }

    let mut left_raw = Vec::new();
    enumerate_half(&amounts[..mid], target, 0, 0, 0, 0, &mut left_raw);
    let mut right_raw = Vec::new();
    enumerate_half(&amounts[mid..], target, 0, 0, 0, 0, &mut right_raw);

    // Group right half by exact sum: store total count, count of singletons
    // (only relevant when left is empty, since total subset size must be >= 2),
    // and up to MAX_COMBINATION_EXAMPLES representative bitmasks.
    #[derive(Default)]
    struct HalfBucket {
        count_ge2: u64,
        count_eq1: u64,
        count_eq0: u64,
        sample_masks: Vec<(u32, u8)>,
    }

    let mut right_map: BTreeMap<i128, HalfBucket> = BTreeMap::new();
    for (sum, mask, bits) in right_raw {
        let bucket = right_map.entry(sum).or_default();
        match bits {
            0 => bucket.count_eq0 = bucket.count_eq0.saturating_add(1),
            1 => bucket.count_eq1 = bucket.count_eq1.saturating_add(1),
            _ => bucket.count_ge2 = bucket.count_ge2.saturating_add(1),
        }
        if bucket.sample_masks.len() < MAX_COMBINATION_EXAMPLES + 1 {
            bucket.sample_masks.push((mask, bits));
        }
    }

    let mut total_count: u64 = 0;
    let mut examples: Vec<Vec<u64>> = Vec::new();

    for (l_sum, l_mask, l_bits) in left_raw {
        let need = target - l_sum;
        let Some(bucket) = right_map.get(&need) else {
            continue;
        };
        let matching_here = match l_bits {
            0 => bucket.count_ge2,
            1 => bucket.count_eq1.saturating_add(bucket.count_ge2),
            _ => bucket
                .count_eq0
                .saturating_add(bucket.count_eq1)
                .saturating_add(bucket.count_ge2),
        };
        if matching_here == 0 {
            continue;
        }
        total_count = total_count.saturating_add(matching_here);
        if examples.len() < MAX_COMBINATION_EXAMPLES {
            for &(r_mask, r_bits) in &bucket.sample_masks {
                if usize::from(l_bits) + usize::from(r_bits) < 2 {
                    continue;
                }
                let mut subset = Vec::new();
                for (i, &ord) in ordinals[..mid].iter().enumerate() {
                    if (l_mask & (1u32 << i)) != 0 {
                        subset.push(ord);
                    }
                }
                for (i, &ord) in ordinals[mid..].iter().enumerate() {
                    if (r_mask & (1u32 << i)) != 0 {
                        subset.push(ord);
                    }
                }
                subset.sort_unstable();
                if !examples.contains(&subset) {
                    examples.push(subset);
                    if examples.len() >= MAX_COMBINATION_EXAMPLES {
                        break;
                    }
                }
            }
        }
    }

    match total_count {
        0 => CombinationSearchOutcome::None,
        1 => CombinationSearchOutcome::Unique {
            entry_ordinals: examples.into_iter().next().unwrap_or_default(),
        },
        _ => {
            examples.sort();
            examples.truncate(MAX_COMBINATION_EXAMPLES);
            CombinationSearchOutcome::Ambiguous {
                total_count,
                first_three: examples,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_reference::reconciliation::{RefBankLine, RefBookEntry, naive_fallback_match};

    fn entry(ordinal: u64, amount: i128, day: i32, reference: &str) -> BookCandidateEntry {
        BookCandidateEntry {
            entry_ref: EntryRef {
                vid: VId(u128::from(ordinal) + 1),
                entry_digest: domain_digest(b"test:bank-entry", &[&ordinal.to_le_bytes()]),
            },
            entry_ordinal: ordinal,
            effective_date: DateDay(day),
            side: Side::Debit,
            amount: Amount::new(UnitId(1), amount),
            counterparty: String::new(),
            reference: reference.into(),
        }
    }

    fn line(ordinal: u32, amount: i128, day: i32, reference: &str) -> BankStatementLine {
        BankStatementLine {
            statement_oid: Oid([7; 32]),
            statement_seq: 1,
            line_ordinal: ordinal,
            booking_date: DateDay(day),
            value_date: DateDay(day),
            side: Side::Credit,
            amount: Amount::new(UnitId(1), amount),
            counterparty: String::new(),
            reference: reference.into(),
        }
    }

    fn config(pinned: bool) -> MatcherConfig {
        MatcherConfig {
            policy_epoch: Some([19; 32]),
            enforced_policy_epoch: [19; 32],
            max_date_window_days: 5,
            pinned_fallback_only: pinned,
            advisory_learned_scores_bps: BTreeMap::new(),
        }
    }

    #[test]
    fn date_advice_replays_the_original_proposal_and_requires_a_strict_minimum() {
        let source = line(0, 1200, 10, "invoice");
        let far = entry(7, 1200, 7, "invoice");
        let near = entry(23, 1200, 11, "invoice");
        let propose = |entries: &[BookCandidateEntry]| {
            match_bank_lines(
                core::slice::from_ref(&source),
                entries,
                &config(true),
                VId(30),
            )
            .unwrap()
            .pop()
            .unwrap()
        };
        let suggest = |pinned: &ReconciliationMatch, entries: &[&BookCandidateEntry]| {
            suggest_closest_bank_leg(&source, pinned, entries, [19; 32], 5)
        };
        let mut pinned = propose(&[far.clone(), near.clone()]);
        let choices = [&far, &near];
        let advice = suggest(&pinned, &choices).unwrap().unwrap();
        assert_eq!(pinned.matched_entry_ordinal, Some(7));
        assert_eq!(advice.matched_entry_ordinal, Some(23));
        assert_eq!(advice.book_entry_refs, vec![near.entry_ref]);
        assert!(advice.decision_card.verify_replay([19; 32]).is_ok());
        let other = entry(42, 1200, 9, "invoice");
        let tie = propose(&[far.clone(), near.clone(), other.clone()]);
        assert_eq!(suggest(&tie, &[&far, &near, &other]).unwrap(), None);
        assert!(suggest(&tie, &choices).is_err());
        assert!(suggest(&pinned, &[&far, &far]).is_err());
        assert!(suggest(&pinned, &[&far, &entry(23, 1201, 11, "invoice")]).is_err());
        pinned.decision_card.features[0].value += 1;
        assert!(matches!(
            suggest(&pinned, &choices),
            Err(ReconciliationError::InvalidField("pinned bank proposal"))
        ));
    }

    #[test]
    fn match_validation_reports_exact_residuals_or_typed_overflow() {
        let config = config(true);
        for (bank_side, book_side, sign) in [
            (Side::Credit, Side::Debit, 1),
            (Side::Debit, Side::Credit, -1),
        ] {
            let mut bank = line(0, i128::MAX, 20, "cash");
            bank.side = bank_side;
            let mut cash = entry(0, i128::MAX, 20, "cash");
            cash.side = book_side;
            let mut matches = match_bank_lines(
                core::slice::from_ref(&bank),
                core::slice::from_ref(&cash),
                &config,
                VId(71),
            )
            .unwrap();
            let matched = matches.pop().unwrap();
            let line_id = bank.oid().unwrap();
            let bank_net = bank.signed_cash_delta();
            let mut lines = BTreeMap::from([(line_id, bank)]);
            let validate = |lines: &BTreeMap<_, _>, cash: BookCandidateEntry| {
                matched.validate(
                    config.enforced_policy_epoch,
                    lines,
                    &BTreeMap::from([(cash.entry_ref, cash)]),
                )
            };
            assert_eq!(validate(&lines, cash.clone()), matched.oid());

            let mut one_off = cash.clone();
            one_off.amount.mantissa = i128::MAX - 1;
            assert_eq!(
                validate(&lines, one_off.clone()),
                Err(ReconciliationError::UnexplainedResidual {
                    bank_net_mantissa: bank_net,
                    book_net_mantissa: one_off.signed_cash_delta(),
                    unexplained_delta: sign,
                })
            );
            cash.side = cash.side.flipped();
            assert_eq!(
                validate(&lines, cash.clone()),
                Err(ReconciliationError::Overflow("unexplained cash delta"))
            );
            cash.amount.mantissa = i128::MIN;
            assert_eq!(
                validate(&lines, cash.clone()),
                Err(ReconciliationError::InvalidField("book entry amount"))
            );
            lines.get_mut(&line_id).unwrap().amount.mantissa = i128::MIN;
            assert_eq!(
                validate(&lines, cash),
                Err(ReconciliationError::InvalidField("bank line amount"))
            );
        }
    }

    #[test]
    fn match_validation_binds_residual_to_a_distinct_committed_cash_leg() {
        let config = config(true);
        let line = line(0, 100, 20, "cash");
        let bank = BTreeMap::from([(line.oid().unwrap(), line.clone())]);
        let primary = entry(0, 97, 20, "cash");
        let fee = entry(1, 3, 20, "fee");
        let mut matched = match_bank_lines(&[line], &[], &config, VId(71))
            .unwrap()
            .pop()
            .unwrap();
        matched.book_entry_refs.push(primary.entry_ref);
        matched.residual = Some(ResidualExplanation {
            residual_entry_ref: fee.entry_ref,
            signed_cash_delta: 3,
            law_id: "bank-fee".into(),
        });

        let mut book = BTreeMap::from([(primary.entry_ref, primary.clone())]);
        assert_eq!(
            matched.validate(config.enforced_policy_epoch, &bank, &book),
            Err(ReconciliationError::InvalidField("unknown book_entry_ref"))
        );
        book.insert(fee.entry_ref, fee);
        assert_eq!(
            matched.validate(config.enforced_policy_epoch, &bank, &book),
            matched.oid()
        );

        matched.residual.as_mut().unwrap().signed_cash_delta = 4;
        assert_eq!(
            matched.validate(config.enforced_policy_epoch, &bank, &book),
            Err(ReconciliationError::InvalidField("residual cash amount"))
        );

        matched.residual.as_mut().unwrap().residual_entry_ref = primary.entry_ref;
        assert_eq!(
            matched.validate(config.enforced_policy_epoch, &bank, &book),
            Err(ReconciliationError::InvalidField("residual cash entry"))
        );
    }

    #[test]
    fn match_validation_refuses_duplicate_bank_lines_or_book_entries() {
        let config = config(true);
        let bank_100 = line(0, 100, 20, "cash");
        let bank_200 = line(1, 200, 20, "cash");
        let bank_100_id = bank_100.oid().unwrap();
        let bank_200_id = bank_200.oid().unwrap();
        let bank = BTreeMap::from([(bank_100_id, bank_100.clone()), (bank_200_id, bank_200)]);
        let book_100 = entry(0, 100, 20, "cash");
        let book_200 = entry(1, 200, 20, "cash");
        let book = BTreeMap::from([
            (book_100.entry_ref, book_100.clone()),
            (book_200.entry_ref, book_200.clone()),
        ]);

        let base = match_bank_lines(core::slice::from_ref(&bank_100), &[], &config, VId(71))
            .unwrap()
            .pop()
            .unwrap();

        // Positive control: distinct, source-bound 1-to-1 match validates cleanly.
        let valid = match_bank_lines(
            core::slice::from_ref(&bank_100),
            core::slice::from_ref(&book_100),
            &config,
            VId(71),
        )
        .unwrap()
        .pop()
        .unwrap();
        assert_eq!(
            valid.validate(config.enforced_policy_epoch, &bank, &book),
            valid.oid()
        );

        // Negative control 1: repeating one $100 bank line twice must never satisfy a $200 book entry.
        let mut dup_bank = base.clone();
        dup_bank.bank_line_ids = vec![bank_100_id, bank_100_id];
        dup_bank.book_entry_refs = vec![book_200.entry_ref];
        assert_eq!(
            dup_bank.validate(config.enforced_policy_epoch, &bank, &book),
            Err(ReconciliationError::InvalidField(
                "duplicate bank_line_id in match"
            ))
        );

        // Negative control 2: repeating one $100 book entry twice must never satisfy a $200 bank line.
        let mut dup_book = base;
        dup_book.bank_line_ids = vec![bank_200_id];
        dup_book.book_entry_refs = vec![book_100.entry_ref, book_100.entry_ref];
        assert_eq!(
            dup_book.validate(config.enforced_policy_epoch, &bank, &book),
            Err(ReconciliationError::InvalidField(
                "duplicate book_entry_ref in match"
            ))
        );
    }

    /// The incumbent exhaustive selection, sharing only the unchanged scoring
    /// and card construction. Counts every visited leg, including consumed ones.
    fn literal(
        lines: &[BankStatementLine],
        entries: &[BookCandidateEntry],
        config: &MatcherConfig,
    ) -> Result<(Vec<ReconciliationMatch>, usize), ReconciliationError> {
        let mut consumed = BTreeSet::new();
        let mut visits = 0;
        let mut out = Vec::new();
        for line in lines {
            let oid = line.oid()?;
            let result = match_line(
                line,
                oid,
                &normalize_reference(&line.reference),
                &normalize_counterparty(&line.counterparty),
                entries
                    .iter()
                    .inspect(|_| visits += 1)
                    .filter(|entry| !consumed.contains(&entry.entry_ordinal)),
                config,
                VId(71),
            )?;
            if let Some(ordinal) = result.matched_entry_ordinal {
                consumed.insert(ordinal);
            }
            out.push(result);
        }
        Ok((out, visits))
    }

    fn compare(
        lines: &[BankStatementLine],
        entries: &[BookCandidateEntry],
        config: &MatcherConfig,
    ) {
        let expected = literal(lines, entries, config).map(|(matches, _)| matches);
        let actual = match_bank_lines(lines, entries, config, VId(71));
        assert_eq!(actual, expected);
        if let (Ok(actual), Ok(expected)) = (actual, expected) {
            for (actual, expected) in actual.iter().zip(expected) {
                assert_eq!(actual.canonical_bytes(), expected.canonical_bytes());
                actual
                    .decision_card
                    .verify_replay(config.enforced_policy_epoch)
                    .unwrap();
            }
        }
    }

    #[test]
    fn indexed_bank_match_preserves_complete_cards_and_independent_fallback() {
        let references = ["", " INV-1 ", "inv-1", "inv-2", "other"];
        let parties = ["", "Acme, Inc.", "ACME", "Other LLC"];
        for seed in 0..24u64 {
            let mut state = seed + 1;
            let mut next = || {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                state >> 32
            };
            let entries: Vec<_> = (0..80)
                .map(|i| {
                    let mut e = entry(
                        (i * 17) % 59,
                        1 + i128::from(next() % 5),
                        90 + (next() % 21) as i32,
                        references[(next() % references.len() as u64) as usize],
                    );
                    e.entry_ref.vid = VId(u128::from(i) + 1);
                    e.side = if next().is_multiple_of(2) {
                        Side::Debit
                    } else {
                        Side::Credit
                    };
                    e.counterparty = parties[(next() % parties.len() as u64) as usize].into();
                    e
                })
                .collect();
            let lines: Vec<_> = (0..40)
                .map(|i| {
                    let mut l = line(
                        i,
                        1 + i128::from(next() % 5),
                        90 + (next() % 21) as i32,
                        references[(next() % references.len() as u64) as usize],
                    );
                    l.side = if next().is_multiple_of(2) {
                        Side::Debit
                    } else {
                        Side::Credit
                    };
                    l.counterparty = parties[(next() % parties.len() as u64) as usize].into();
                    l
                })
                .collect();
            for pinned in [false, true] {
                let mut cfg = config(pinned);
                for line in &lines {
                    cfg.advisory_learned_scores_bps
                        .insert((line.oid().unwrap(), seed), 9999);
                }
                compare(&lines, &entries, &cfg);
                cfg.policy_epoch = Some([20; 32]);
                compare(&lines, &entries, &cfg);
            }
            let reference_lines: Vec<_> = lines
                .iter()
                .map(|line| RefBankLine {
                    line_id: line.oid().unwrap().0,
                    booking_date: line.booking_date,
                    signed_mantissa: line.signed_cash_delta(),
                    reference: line.reference.clone(),
                })
                .collect();
            let reference_entries: Vec<_> = entries
                .iter()
                .map(|entry| RefBookEntry {
                    entry_ordinal: entry.entry_ordinal,
                    effective_date: entry.effective_date,
                    signed_mantissa: entry.signed_cash_delta(),
                    reference: entry.reference.clone(),
                })
                .collect();
            let actual = match_bank_lines(&lines, &entries, &config(true), VId(71)).unwrap();
            let selected: Vec<_> = actual
                .iter()
                .map(|m| (m.bank_line_ids[0].0, m.matched_entry_ordinal))
                .collect();
            assert_eq!(
                selected,
                naive_fallback_match(&reference_lines, &reference_entries, 5)
            );
        }
    }

    #[test]
    fn indexed_bank_match_keeps_error_precedence_and_extreme_date_windows() {
        let mut entries = vec![entry(9, 100, 1, "x"), entry(7, 200, 2, "y")];
        entries[1].amount.unit = UnitId(3);
        let mut later = entry(1, 100, 1, "x");
        later.amount.unit = UnitId(2);
        entries.push(later);
        let mut lines = vec![line(1, 100, 1, "x")];
        compare(&lines, &entries, &config(true));
        assert!(matches!(
            match_bank_lines(&lines, &entries, &config(true), VId(71)),
            Err(ReconciliationError::UnitMismatch {
                actual: UnitId(3),
                ..
            })
        ));
        lines[0].amount.mantissa = 0;
        compare(&lines, &entries, &config(true));
        assert!(matches!(
            match_bank_lines(&lines, &entries, &config(true), VId(71)),
            Err(ReconciliationError::InvalidField("amount.mantissa"))
        ));
        compare(&[], &entries, &config(true));

        let entries: Vec<_> = [i32::MIN, -1, 0, 1, i32::MAX]
            .into_iter()
            .enumerate()
            .map(|(i, day)| entry(i as u64, i128::MAX, day, ""))
            .collect();
        for window in [i32::MIN, -1, 0, 1, i32::MAX] {
            let mut cfg = config(true);
            cfg.max_date_window_days = window;
            for day in [i32::MIN, -1, 0, 1, i32::MAX] {
                compare(&[line(1, i128::MAX, day, "")], &entries, &cfg);
            }
        }
    }

    #[test]
    fn indexed_bank_match_consumes_ordinal_aliases_and_preserves_adaptive_ties() {
        let mut entries = vec![
            entry(8, 100, 100, "a"),
            entry(8, 100, 100, "a"),
            entry(2, 100, 100, "b"),
        ];
        entries[1].entry_ref.vid = VId(99);
        for entry in &mut entries {
            entry.counterparty = "Acme Ltd".into();
        }
        let mut lines = vec![
            line(1, 100, 100, "a"),
            line(2, 100, 100, "a"),
            line(3, 100, 100, "b"),
        ];
        for line in &mut lines {
            line.counterparty = "ACME, INC".into();
        }
        for pinned in [true, false] {
            compare(&lines, &entries, &config(pinned));
        }
        let actual = match_bank_lines(&lines, &entries, &config(true), VId(71)).unwrap();
        assert_eq!(
            actual
                .iter()
                .map(|m| m.matched_entry_ordinal)
                .collect::<Vec<_>>(),
            vec![Some(8), None, Some(2)]
        );
        // Once all candidates are consumed, another unit is not an error.
        let entries = vec![entry(1, 100, 100, "a")];
        let mut lines = vec![line(1, 100, 100, "a"), line(2, 100, 100, "a")];
        lines[1].amount.unit = UnitId(2);
        compare(&lines, &entries, &config(true));
    }

    #[test]
    fn indexed_bank_match_visits_only_eligible_candidates_at_one_hundred_thousand() {
        for count in [1_000, 10_000, 100_000] {
            let entries: Vec<_> = (0..count)
                .map(|i| entry(i as u64, 100, 100, &format!("invoice-{i}")))
                .collect();
            let mut index = CashCandidateIndex::new(&entries);
            for i in (0..count).rev() {
                let line = line(i as u32, 100, 100, &format!("invoice-{i}"));
                let selected = index.select(&line, &line.reference, "", 5).unwrap();
                assert_eq!(selected, BTreeSet::from([i]));
                index.consume(entries[i].entry_ordinal, &entries);
            }
            assert_eq!(index.range_visits, count);
            assert!(index.units.is_empty());
            let absent = line(0, 100, 100, "");
            assert!(index.select(&absent, "", "", 5).unwrap().is_empty());
            assert_eq!(index.range_visits, count);
        }
    }

    #[test]
    fn indexed_bank_match_date_ranges_do_not_visit_unrelated_history() {
        let entries: Vec<_> = (0..100_000)
            .map(|i| entry(i as u64, 100, i, "same-reference"))
            .collect();
        let mut index = CashCandidateIndex::new(&entries);
        for day in (0..100_000).step_by(100) {
            let line = line(day as u32, 100, day, "");
            let selected = index.select(&line, "", "", 0).unwrap();
            assert_eq!(selected, BTreeSet::from([day as usize]));
        }
        assert_eq!(index.range_visits, 1_000);
    }

    #[test]
    fn indexed_bank_match_agrees_with_live_exhaustive_incumbent_at_scale() {
        compare_exhaustive_at_scale(1_000);
    }

    #[test]
    #[ignore = "explicit 100-million-visit incumbent benchmark; run with --ignored --nocapture"]
    fn indexed_bank_match_ten_thousand_lines_agree_with_live_exhaustive_incumbent() {
        compare_exhaustive_at_scale(10_000);
    }

    fn compare_exhaustive_at_scale(count: u32) {
        let entries: Vec<_> = (0..count)
            .map(|i| entry(i as u64, i128::from(i) + 1, 100, ""))
            .collect();
        let lines: Vec<_> = (0..count)
            .map(|i| line(i, i128::from(i) + 1, 100, ""))
            .collect();
        let cfg = config(true);
        let start = std::time::Instant::now();
        let actual = match_bank_lines(&lines, &entries, &cfg, VId(71)).unwrap();
        let indexed = start.elapsed();
        let start = std::time::Instant::now();
        let (expected, visits) = literal(&lines, &entries, &cfg).unwrap();
        let exhaustive = start.elapsed();
        assert_eq!(actual, expected);
        assert_eq!(visits, (count as usize) * (count as usize));
        assert_eq!(actual.len(), count as usize);
        assert!(actual.iter().all(|m| m.matched_entry_ordinal.is_some()));
        eprintln!(
            "bank matcher: {count} lines, {count} cash legs; indexed={indexed:?}, exhaustive={exhaustive:?}, exhaustive_visits={visits}; outputs identical"
        );
    }

    /// Acceptance test for `fa-r8zg.3`: `pinned_bank_candidate` exact match,
    /// date-window boundary, reference normalization/mismatch, ambiguous
    /// reference refusal, and deterministic replayable `DecisionCard`.
    #[test]
    fn pinned_bank_candidate_decision_card() {
        let stmt = line(1, 50_000, 100, "INV-2026-0042");
        let exact_match = entry(10, 50_000, 100, "  inv-2026-0042  ");
        let exact_tie = entry(14, 50_000, 100, "INV-2026-0042");
        let boundary_ok = entry(11, 50_000, 103, "INV-2026-0042");
        let boundary_out = entry(12, 50_000, 104, "INV-2026-0042");
        let wrong_ref = entry(13, 50_000, 100, "INV-2026-9999");

        assert!(pinned_bank_candidate(&stmt, &exact_match, 3).unwrap());
        assert!(pinned_bank_candidate(&stmt, &boundary_ok, 3).unwrap());
        assert!(!pinned_bank_candidate(&stmt, &boundary_out, 3).unwrap());
        assert!(!pinned_bank_candidate(&stmt, &wrong_ref, 3).unwrap());

        // Tied candidates (same amount, normalized reference, and booking date) break ties
        // deterministically by lowest entry_ordinal regardless of input slice order, and
        // emit a replayable DecisionCard recording both candidates and passing fallback checks.
        let cfg = config(true);
        let run_a = match_bank_lines(
            std::slice::from_ref(&stmt),
            &[exact_match.clone(), exact_tie.clone()],
            &cfg,
            VId(99),
        )
        .unwrap();
        let run_b = match_bank_lines(
            std::slice::from_ref(&stmt),
            &[exact_tie.clone(), exact_match.clone()],
            &cfg,
            VId(99),
        )
        .unwrap();
        assert_eq!(run_a.len(), 1);
        assert_eq!(run_a[0].matched_entry_ordinal, Some(10));
        assert_eq!(run_b[0].matched_entry_ordinal, Some(10));
        assert_eq!(run_a[0].decision_card.candidates.len(), 2);
        run_a[0].decision_card.validate_fallback().unwrap();

        // Identical invocation replays bit-for-bit.
        let run_a_repeat = match_bank_lines(
            std::slice::from_ref(&stmt),
            &[exact_match.clone(), exact_tie],
            &cfg,
            VId(99),
        )
        .unwrap();
        assert_eq!(run_a, run_a_repeat, "decision card must replay bit-for-bit");

        // Incompatible reference / out-of-window entries yield no match under config window.
        let far_out = entry(
            15,
            50_000,
            100 + cfg.max_date_window_days + 1,
            "INV-2026-0042",
        );
        let unmatched = match_bank_lines(
            std::slice::from_ref(&stmt),
            &[far_out, wrong_ref],
            &cfg,
            VId(99),
        )
        .unwrap();
        assert_eq!(unmatched[0].matched_entry_ordinal, None);
    }

    /// Acceptance test for `fa-r8zg.34`: `PersonSelected` v1 requires an exact
    /// zero-tolerance sum across 1:1, 1:N batch, and N:1 split shapes, records
    /// both bank and ledger texts/dates/deltas/proposer/reason, and enforces
    /// single-use of every leg and partial leg amount.
    #[test]
    fn person_selected_match_needs_an_exact_sum_and_records_both_texts() {
        let mut b_line = line(1, 12_500, 100, "ACH DEBIT ACME CHAIRS 0088");
        b_line.side = Side::Debit;
        b_line.counterparty = "ACME CHAIRS".into();

        let mut e_leg = entry(10, 12_500, 99, "Office chairs, inv 88");
        e_leg.side = Side::Credit;
        e_leg.counterparty = "Acme Office Supply".into();

        // Exact law refuses because the reference texts differ.
        assert!(!pinned_bank_candidate(&b_line, &e_leg, 3).unwrap());

        // 1:1 PersonSelected v1 succeeds and records both texts, dates, delta, proposer, reason.
        let bank_import = Oid([7; 32]);
        let one_to_one = PersonSelectedMatch {
            law_version: PERSON_SELECTED_LAW_VERSION,
            bank_import,
            bank_lines: vec![PersonSelectedBankLine::from_line(&b_line).unwrap()],
            ledger_legs: vec![PersonSelectedLedgerLeg::from_candidate(
                &e_leg,
                0,
                b_line.booking_date,
                None,
            )],
            proposer: VId(501),
            reason: "ACH debit for Acme invoice 88".into(),
        };
        assert_eq!(one_to_one.shape().unwrap(), PersonSelectedShape::OneToOne);
        let oid = one_to_one.validate().unwrap();
        let bytes = one_to_one.canonical_bytes().unwrap();
        let decoded = PersonSelectedMatch::decode(&bytes).unwrap();
        assert_eq!(decoded, one_to_one);
        assert_eq!(decoded.oid().unwrap(), oid);
        assert!(decoded.bank_lines[0].bank_text.contains("ACME CHAIRS 0088"));
        assert!(
            decoded.ledger_legs[0]
                .ledger_text
                .contains("Office chairs, inv 88")
        );
        assert_eq!(decoded.ledger_legs[0].date_delta_days, 1);

        // Off by 1 cent is refused with exact unexplained delta (no tolerance).
        let mut off_by_cent = one_to_one.clone();
        off_by_cent.ledger_legs[0].matched_amount.mantissa = 12_499;
        assert_eq!(
            off_by_cent.validate(),
            Err(ReconciliationError::UnexplainedResidual {
                bank_net_mantissa: -12_500,
                book_net_mantissa: -12_499,
                unexplained_delta: -1,
            })
        );

        // Blank reason refused.
        let mut blank_reason = one_to_one.clone();
        blank_reason.reason = "   ".into();
        assert_eq!(
            blank_reason.validate(),
            Err(ReconciliationError::InvalidField("reason"))
        );

        // Unit mismatch refused.
        let mut bad_unit = one_to_one.clone();
        bad_unit.ledger_legs[0].leg_amount.unit = UnitId(2);
        assert!(matches!(
            bad_unit.validate(),
            Err(ReconciliationError::UnitMismatch { .. })
        ));

        // 1:N batch deposit: one bank credit = exact sum of three debit receipts.
        let batch_line = line(2, 60_000, 105, "BATCH DEPOSIT 0405");
        let r1 = entry(21, 15_000, 104, "Receipt A");
        let r2 = entry(22, 20_000, 104, "Receipt B");
        let r3 = entry(23, 25_000, 105, "Receipt C");
        let batch = PersonSelectedMatch {
            law_version: PERSON_SELECTED_LAW_VERSION,
            bank_import,
            bank_lines: vec![PersonSelectedBankLine::from_line(&batch_line).unwrap()],
            ledger_legs: vec![
                PersonSelectedLedgerLeg::from_candidate(&r1, 0, batch_line.booking_date, None),
                PersonSelectedLedgerLeg::from_candidate(&r2, 0, batch_line.booking_date, None),
                PersonSelectedLedgerLeg::from_candidate(&r3, 0, batch_line.booking_date, None),
            ],
            proposer: VId(501),
            reason: "Three customer checks deposited in one batch".into(),
        };
        assert_eq!(batch.shape().unwrap(), PersonSelectedShape::OneToManyBatch);
        batch.validate().unwrap();

        // N:1 split payment: two bank lines take stated parts of one ledger leg.
        let split_a = line(3, 40_000, 110, "WIRE PART 1");
        let split_b = line(4, 60_000, 111, "WIRE PART 2");
        let big_receipt = entry(30, 100_000, 109, "Customer settlement");
        let split = PersonSelectedMatch {
            law_version: PERSON_SELECTED_LAW_VERSION,
            bank_import,
            bank_lines: vec![
                PersonSelectedBankLine::from_line(&split_a).unwrap(),
                PersonSelectedBankLine::from_line(&split_b).unwrap(),
            ],
            ledger_legs: vec![PersonSelectedLedgerLeg::from_candidate(
                &big_receipt,
                0,
                split_a.booking_date,
                Some(100_000),
            )],
            proposer: VId(501),
            reason: "Customer paid 1,000.00 in two wires".into(),
        };
        assert_eq!(split.shape().unwrap(), PersonSelectedShape::ManyToOneSplit);
        split.validate().unwrap();

        // Claim tracker enforces single-use across all three shapes + partial legs.
        let mut tracker = LedgerLegClaimTracker::default();
        tracker.apply(&one_to_one).unwrap();
        assert!(tracker.apply(&one_to_one).is_err());
        tracker.apply(&batch).unwrap();
        let part1 = PersonSelectedMatch {
            law_version: PERSON_SELECTED_LAW_VERSION,
            bank_import,
            bank_lines: vec![PersonSelectedBankLine::from_line(&split_a).unwrap()],
            ledger_legs: vec![PersonSelectedLedgerLeg::from_candidate(
                &big_receipt,
                0,
                split_a.booking_date,
                Some(40_000),
            )],
            proposer: VId(501),
            reason: "Part 1 of split wire".into(),
        };
        let part2 = PersonSelectedMatch {
            law_version: PERSON_SELECTED_LAW_VERSION,
            bank_import,
            bank_lines: vec![PersonSelectedBankLine::from_line(&split_b).unwrap()],
            ledger_legs: vec![PersonSelectedLedgerLeg::from_candidate(
                &big_receipt,
                0,
                split_b.booking_date,
                Some(60_000),
            )],
            proposer: VId(501),
            reason: "Part 2 of split wire".into(),
        };
        tracker.apply(&part1).unwrap();
        assert_eq!(
            tracker.remaining_leg_mantissa(big_receipt.entry_ref, 0, 100_000),
            60_000
        );
        tracker.apply(&part2).unwrap();
        assert_eq!(
            tracker.remaining_leg_mantissa(big_receipt.entry_ref, 0, 100_000),
            0
        );
        // Any further claim against the exhausted leg is refused.
        let extra_line = line(5, 1, 112, "OVERCLAIM");
        let overclaim = PersonSelectedMatch {
            law_version: PERSON_SELECTED_LAW_VERSION,
            bank_import,
            bank_lines: vec![PersonSelectedBankLine::from_line(&extra_line).unwrap()],
            ledger_legs: vec![PersonSelectedLedgerLeg::from_candidate(
                &big_receipt,
                0,
                extra_line.booking_date,
                Some(1),
            )],
            proposer: VId(501),
            reason: "Attempt to overclaim leg".into(),
        };
        assert!(tracker.apply(&overclaim).is_err());
    }

    /// Acceptance test for `fa-r8zg.34`: Horowitz & Sahni meet-in-the-middle
    /// offers a multi-leg combination ONLY when count == 1, reports the exact
    /// count + first three examples when >= 2, matches brute force on small
    /// sets, and asks for a narrower date window above 40 candidates.
    #[test]
    fn a_combination_is_offered_only_when_exactly_one_adds_up() {
        // 1. Unique batch combination: only {10, 20, 30} sums to 60_000.
        let deposit = line(1, 60_000, 100, "BATCH DEP");
        let open_unique = vec![
            entry(10, 11_000, 99, "R1"),
            entry(20, 22_000, 99, "R2"),
            entry(30, 27_000, 100, "R3"),
            entry(40, 41_000, 100, "R4"),
            entry(50, 53_000, 100, "R5"),
        ];
        let suggest = |line, legs: &[BookCandidateEntry], window| {
            suggest_matches_for_unmatched_line(line, legs, window, MAX_COMBINATION_CANDIDATES)
                .unwrap()
        };
        let s1 = suggest(&deposit, &open_unique, 5);
        assert_eq!(
            s1.combinations,
            CombinationSearchOutcome::Unique {
                entry_ordinals: vec![10, 20, 30],
            }
        );

        // 2. Ambiguous: 4 combinations sum to 100 ({1,4}, {2,3}, {1,2,5}? let's make exact 4).
        // Amounts: [10, 20, 30, 40, 50, 60, 70, 80, 90] -> target 100.
        let ambig_line = line(2, 100, 100, "AMBIG");
        let open_ambig: Vec<BookCandidateEntry> = [10, 20, 30, 40, 50, 60, 70, 80, 90]
            .into_iter()
            .enumerate()
            .map(|(i, amt)| entry((i + 1) as u64, amt, 100, &format!("E{i}")))
            .collect();
        let s2 = suggest(&ambig_line, &open_ambig, 5);
        // Brute-force verify exact count of subsets of size >= 2 summing to 100.
        let mut brute_count = 0u64;
        for mask in 0u32..(1u32 << open_ambig.len()) {
            if mask.count_ones() < 2 {
                continue;
            }
            let sum: i128 = open_ambig
                .iter()
                .enumerate()
                .filter(|(i, _)| (mask & (1u32 << i)) != 0)
                .map(|(_, e)| e.amount.mantissa)
                .sum();
            if sum == 100 {
                brute_count += 1;
            }
        }
        match s2.combinations {
            CombinationSearchOutcome::Ambiguous {
                total_count,
                first_three,
            } => {
                assert_eq!(total_count, brute_count);
                assert!(total_count >= 4);
                assert_eq!(first_three.len(), 3);
                for combo in &first_three {
                    let sum: i128 = combo
                        .iter()
                        .map(|ord| {
                            open_ambig
                                .iter()
                                .find(|e| e.entry_ordinal == *ord)
                                .unwrap()
                                .amount
                                .mantissa
                        })
                        .sum();
                    assert_eq!(sum, 100);
                }
            }
            other => panic!("expected Ambiguous({brute_count}), got {other:?}"),
        }

        // 3. Exact-amount near miss with differing reference is listed with reason,
        //    not offered as a multi-leg combination.
        let single_diff = line(3, 50_000, 100, "ACH ACME 88");
        let open_near = vec![entry(77, 50_000, 100, "Office chairs inv 88")];
        let s3 = suggest(&single_diff, &open_near, 5);
        assert_eq!(s3.combinations, CombinationSearchOutcome::None);
        assert_eq!(s3.exact_amount_near_misses.len(), 1);
        assert_eq!(s3.exact_amount_near_misses[0].entry_ordinal, 77);
        assert!(
            s3.exact_amount_near_misses[0]
                .rejection_reason
                .contains("reference differs")
        );

        // 4. Above 40 open legs asks for a narrower date window instead of timing out.
        let big_line = line(4, 10_000, 100, "BIG WINDOW");
        let too_many: Vec<BookCandidateEntry> = (1..=41)
            .map(|i| entry(i, i128::from(i) * 100, 100, &format!("L{i}")))
            .collect();
        let s4 = suggest(&big_line, &too_many, 30);
        assert_eq!(
            s4.combinations,
            CombinationSearchOutcome::TooManyCandidates {
                count: 41,
                limit: MAX_COMBINATION_CANDIDATES,
            }
        );

        // 5. A caller with many lines lowers the limit, and is told the one used.
        let lowered = suggest_matches_for_unmatched_line(&deposit, &open_unique, 5, 4).unwrap();
        assert_eq!(
            lowered.combinations,
            CombinationSearchOutcome::TooManyCandidates { count: 5, limit: 4 }
        );
    }
}
