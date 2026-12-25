//! Cash that a person selects for the bank lines the exact law leaves open.
//!
//! A bank's words seldom equal the ledger's, one deposit covers several
//! receipts, and one receipt can arrive in parts. The report suggests what
//! adds up; a person records a selection with a reason, and a second person
//! confirms it. The kernel reviews both against the book.

use super::*;
use fa_journal::bank as native;
use fa_policy::bank_matching::{
    MAX_COMBINATION_CANDIDATES, normalize_reference, suggest_matches_for_unmatched_line,
};

/// The most partial sums one report enumerates while it looks for combinations.
const COMBINATION_WORK: usize = 1 << 21;

/// Lines of one retained import, by their ordinals, and the cash legs that a
/// person says explain them.
#[derive(Clone, Debug)]
pub struct BankProposalRequest {
    pub manifest_oid: Oid,
    pub line_ordinals: Vec<u32>,
    pub legs: Vec<BankProposalLeg>,
    pub reason: String,
}

/// How many cash legs each of `open_lines` lines may combine. A search sums
/// both halves of its legs, so every second leg doubles a line's work, and
/// many open lines share a fixed amount of it.
fn combination_limit(open_lines: usize) -> usize {
    let per_half = (COMBINATION_WORK / 2 / open_lines.max(1)).max(1);
    (2 * per_half.ilog2() as usize).min(MAX_COMBINATION_CANDIDATES)
}

fn selection_refusal(message: impl Into<String>, fix: impl Into<String>) -> Refusal {
    Refusal::new(
        code::BANK_MATCH,
        exit::REFUSAL,
        message,
        "plan §5.7 (a selected bank match names retained bank lines and recorded cash legs)",
        fix,
    )
}

/// Where the manifest lists the lines with these ordinals.
fn line_positions(ordinals: &[u32], manifest: &BankImportManifest) -> Result<Vec<usize>, Refusal> {
    let count = manifest.line_oids.len();
    let position = |ordinal: &u32| {
        let position = usize::try_from(ordinal.checked_sub(1)?).ok()?;
        (position < count).then_some(position)
    };
    ordinals
        .iter()
        .map(|ordinal| {
            position(ordinal).ok_or_else(|| {
                selection_refusal(
                    format!(
                        "this statement has no line {ordinal}; it has {count} lines, counted from 1"
                    ),
                    "take the line ordinals from `fa bank match --import <manifest-oid> --json`",
                )
            })
        })
        .collect()
}

/// The exact law's comparison of words: a bank that gives none agrees with any.
fn words_agree(miss: &NearMissCandidate) -> bool {
    let words = normalize_reference(&miss.bank_reference);
    words.is_empty() || words == normalize_reference(&miss.ledger_reference)
}

impl BankMatchReport {
    /// How much of a candidate leg no active match holds.
    #[must_use]
    pub fn left_of(&self, leg: &BankMatchCandidate) -> i128 {
        left_of(&self.claimed_cash_legs, leg)
    }

    /// The cash leg that a suggestion names by its ordinal.
    #[must_use]
    pub fn leg(&self, entry_ordinal: u64) -> Option<&BankMatchCandidate> {
        let index = usize::try_from(entry_ordinal).ok()?;
        match index.checked_sub(self.candidates.len()) {
            None => self.candidates.get(index),
            Some(index) => self.distant.get(index),
        }
    }

    /// Whether this leg's entry was never reversed: equal words alone match no
    /// other.
    fn stands(&self, entry_ordinal: u64) -> bool {
        self.leg(entry_ordinal)
            .is_some_and(|leg| leg.reversed_by.is_none())
    }

    /// The free legs with a line's exact amount and a date that the window does
    /// not admit, nearest first. Where the bank's words name some of them, only
    /// those.
    fn outside_window(
        &self,
        line: &BankStatementLine,
        spoken_for: &BTreeSet<u64>,
    ) -> Vec<NearMissCandidate> {
        let days = |leg: &BankMatchCandidate| {
            i64::from(line.booking_date.0) - i64::from(leg.candidate.effective_date.0)
        };
        let mut found: Vec<_> = self
            .candidates
            .iter()
            .chain(&self.distant)
            .filter(|leg| {
                let cash = &leg.candidate;
                cash.side != line.side
                    && cash.amount == line.amount
                    && days(leg).unsigned_abs() > u64::from(self.date_window_days)
                    && cash.effective_date <= self.manifest.statement_date
                    && self.left_of(leg) == line.amount.mantissa
                    && !leg.replaced
                    && !spoken_for.contains(&cash.entry_ordinal)
            })
            .map(|leg| NearMissCandidate {
                entry_ordinal: leg.candidate.entry_ordinal,
                entry_ref: leg.candidate.entry_ref,
                date_delta_days: days(leg),
                bank_reference: line.reference.clone(),
                ledger_reference: leg.candidate.reference.clone(),
                rejection_reason: String::new(),
            })
            .collect();
        if found.iter().any(words_agree) {
            found.retain(words_agree);
        }
        found.sort_by_key(|miss| (miss.date_delta_days.unsigned_abs(), miss.entry_ordinal));
        found
    }

    /// The suggested leg that the exact law itself takes under a wider date
    /// window, by its ordinal, and that window in days. `None` unless exactly
    /// one leg has the line's words and only its date is in the way.
    #[must_use]
    pub fn wider_window(&self, misses: &[NearMissCandidate]) -> Option<(u64, u32)> {
        let mut named = misses.iter().filter(|miss| words_agree(miss));
        let miss = named.next()?;
        if named.next().is_some() || !self.stands(miss.entry_ordinal) {
            return None;
        }
        let days = u32::try_from(miss.date_delta_days.unsigned_abs()).ok()?;
        (days > self.date_window_days).then_some((miss.entry_ordinal, days))
    }

    /// Why the exact law leaves a leg to a person, where it is not the words
    /// alone.
    fn why_not_exact(&self, miss: &NearMissCandidate) -> Option<String> {
        let mut why = Vec::new();
        if !self.stands(miss.entry_ordinal) {
            why.push("the entry was reversed".to_string());
        }
        let days = miss.date_delta_days.unsigned_abs();
        if days > u64::from(self.date_window_days) {
            why.push(format!(
                "the entry's date is {days} days away and the date window is {}",
                self.date_window_days
            ));
        }
        if why.is_empty() {
            return None;
        }
        if !words_agree(miss) {
            why.push(format!(
                "reference differs: bank `{}` vs ledger `{}`",
                miss.bank_reference.trim(),
                miss.ledger_reference.trim()
            ));
        }
        Some(why.join("; "))
    }

    /// What a person might select for each line; `None` for a line that is
    /// matched already or has its one exact proposal. This is advice: nothing
    /// here is a match or a proposal.
    ///
    /// A deposit that the bank returned is a reversed entry, and its money
    /// moved. One is therefore suggested for its own amount, and as part of a
    /// combination where the entries that still stand have none. A cheque can
    /// clear weeks after its date, so a line gets the legs outside the window
    /// too, where nothing inside explains it or only they have its words.
    pub fn suggestions(&self) -> Result<Vec<Option<BankLineSuggestions>>, BookError> {
        let window = i32::try_from(self.date_window_days)
            .map_err(|_| corrupt("the admitted bank date window exceeds i32"))?;
        let occupied: BTreeSet<_> = self.occupied_bank_lines.iter().copied().collect();
        let mut spoken_for = BTreeSet::new();
        let mut open = Vec::with_capacity(self.lines.len());
        let proposed = self.proposals.iter().zip(self.pinned_eligibility()?);
        for (line, (proposal, eligible)) in self.lines.iter().zip(proposed) {
            let exact = proposal
                .matched_entry_ordinal
                .filter(|ordinal| eligible.is_unique() && self.stands(*ordinal));
            spoken_for.extend(exact);
            let matched = occupied.contains(&(line.statement_oid, line.line_ordinal));
            open.push(!matched && exact.is_none());
        }
        let mut standing = Vec::new();
        let mut moved = Vec::new();
        for leg in &self.candidates {
            let left = self.left_of(leg);
            if left == 0 || leg.replaced || spoken_for.contains(&leg.candidate.entry_ordinal) {
                continue;
            }
            let mut free = leg.candidate.clone();
            free.amount.mantissa = left;
            if leg.reversed_by.is_none() {
                standing.push(free.clone());
            }
            moved.push(free);
        }
        let limit = combination_limit(open.iter().filter(|open| **open).count());
        let suggest = |line: &BankStatementLine, legs: &[BookCandidateEntry], limit| {
            suggest_matches_for_unmatched_line(line, legs, window, limit)
                .map_err(|error| corrupt(error.to_string()))
        };
        let explain = |line: &BankStatementLine| -> Result<BankLineSuggestions, BookError> {
            let mut found = suggest(line, &standing, limit)?;
            if standing.len() < moved.len() {
                let none = found.combinations == CombinationSearchOutcome::None;
                let every = suggest(line, &moved, if none { limit } else { 0 })?;
                found.exact_amount_near_misses = every.exact_amount_near_misses;
                if none {
                    found.combinations = every.combinations;
                }
            }
            let adds_up = matches!(
                found.combinations,
                CombinationSearchOutcome::Unique { .. }
                    | CombinationSearchOutcome::Ambiguous { .. }
            );
            let misses = &mut found.exact_amount_near_misses;
            if !misses.iter().any(words_agree) {
                let outside = self.outside_window(line, &spoken_for);
                let explained = adds_up || !misses.is_empty();
                if !explained || outside.iter().any(words_agree) {
                    misses.splice(0..0, outside);
                }
            }
            for miss in misses {
                if let Some(why) = self.why_not_exact(miss) {
                    miss.rejection_reason = why;
                }
            }
            Ok(found)
        };
        self.lines
            .iter()
            .zip(open)
            .map(|(line, open)| open.then(|| explain(line)).transpose())
            .collect()
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Record a person's selection for someone else to confirm. It claims
    /// nothing; the same selection returns the proposal already recorded.
    pub async fn propose_bank_match(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        request: BankProposalRequest,
    ) -> Outcome<BankProposalRecorded> {
        if let Err(denial) = fa_policy::admit_direct_write(capability) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        // It writes what an import of evidence writes, so whoever may not do
        // that, an agent above all, is refused before the statement is read.
        if let Err(refusal) = self.preflight_intake(cx, capability, IntakeAction::BankImport)? {
            return Ok(Err(refusal));
        }
        let at = self.head(cx)?;
        let (import, predecessors) = match self
            .selected_import(cx, capability, request.manifest_oid, at)
            .await?
        {
            Ok(selected) => selected,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let positions = match line_positions(&request.line_ordinals, &import.manifest) {
            Ok(positions) => positions,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let lines = match self
            .line_documents(cx, capability, &import.manifest, &positions)
            .await?
        {
            Ok(lines) => lines,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let description = self.seal_text(cx, "Bank match selected for confirmation")?;
        Ok(native::propose_bank_match(
            &mut self.db,
            cx,
            &self.context,
            capability,
            native::BankProposalRequest {
                import: import.witness,
                predecessors,
                lines,
                legs: request.legs,
                reason: request.reason,
                description,
            },
        )
        .await?)
    }

    /// Record a selection in the holder's own open draft, which is how an
    /// agent proposes. The bank's own statement stays closed: the selection
    /// names its parsed lines, and the second person's confirmation replays it.
    pub async fn propose_bank_match_in_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        draft: &str,
        request: BankProposalRequest,
    ) -> Outcome<BankProposalRecorded> {
        if let Err(refusal) = self.admit_draft_bank(cx, capability, draft)? {
            return Ok(Err(refusal));
        }
        let at = self.head(cx)?;
        let (import, predecessors) = match self
            .witnessed_import_chain(cx, capability, request.manifest_oid, at)
            .await?
        {
            Ok(selected) => selected,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let positions = match line_positions(&request.line_ordinals, import.manifest()) {
            Ok(positions) => positions,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let lines = match self
            .line_documents(cx, capability, import.manifest(), &positions)
            .await?
        {
            Ok(lines) => lines,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let description = self.seal_text(cx, &request.reason)?;
        Ok(native::propose_bank_match_in_draft(
            &mut self.db,
            cx,
            &self.context,
            capability,
            draft,
            native::BankProposalRequest {
                import,
                predecessors,
                lines,
                legs: request.legs,
                reason: request.reason,
                description,
            },
        )
        .await?)
    }

    /// Every selection that the draft `name` proposes, confirmed or not,
    /// oldest first, for a whole-book reader who may see the draft.
    pub async fn draft_bank_proposals(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
    ) -> Outcome<Vec<BankProposal>> {
        Ok(native::draft_bank_proposals(&mut self.db, cx, &self.context, capability, name).await?)
    }

    /// Whether the book held this very interpretation of the statement by
    /// `at`, so that a selection can name its lines.
    pub(crate) fn bank_import_retained(
        &self,
        cx: &PurposeContexts,
        input: &BankPreview,
        at: CommitSeq,
    ) -> Result<bool, BookError> {
        let receipt = self.bank_import_receipt(cx, &input.manifest, input.manifest_oid)?;
        Ok(matches!(receipt, Ok(Some(receipt)) if receipt.recorded_at <= at))
    }

    /// Confirm a recorded selection as its second person: one match per bank
    /// line, all in one commit. An exact retry returns the original matches.
    pub async fn confirm_bank_proposal(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        proposal: VId,
    ) -> Outcome<Vec<BankMatchRecorded>> {
        if let Err(denial) = fa_policy::admit_direct_write(capability) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.authorize_bank(cx, capability)? {
            return Ok(Err(refusal));
        }
        let recorded =
            match native::read_bank_proposal(&mut self.db, cx, &self.context, capability, proposal)
                .await?
            {
                Ok(recorded) => recorded,
                Err(refusal) => return Ok(Err(refusal)),
            };
        let (import, predecessors) = match self
            .selected_import(cx, capability, recorded.bank_import, recorded.recorded_at)
            .await?
        {
            Ok(selected) => selected,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut known = BTreeMap::new();
        for (position, line) in import.lines.iter().enumerate() {
            let oid = line.oid().map_err(|error| corrupt(error.to_string()))?;
            known.insert(oid, position);
        }
        let positions: Option<Vec<_>> = recorded
            .lines
            .iter()
            .map(|(line, _)| known.get(line).copied())
            .collect();
        let Some(positions) = positions else {
            return Ok(Err(closure_drift(
                "a recorded bank match proposal selects a line its import does not hold",
            )));
        };
        let lines = match self
            .line_documents(cx, capability, &import.manifest, &positions)
            .await?
        {
            Ok(lines) => lines,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(native::confirm_bank_proposal(
            &mut self.db,
            cx,
            &self.context,
            capability,
            native::BankSelectionRequest {
                import: import.witness,
                predecessors,
                lines,
                proposal,
            },
        )
        .await?)
    }

    /// Let one person confirm the bank matches they selected themselves, or
    /// stop letting them. A Human with schema authority decides, with a
    /// reason; every reconciliation then counts such matches apart.
    pub async fn record_bank_self_confirmation(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        allowed: bool,
        reason: &str,
        key: &[u8],
    ) -> Outcome<BankSelfConfirmationRecorded> {
        let description = self.seal_text(cx, "Whether one person may confirm a selected match")?;
        Ok(native::record_bank_self_confirmation(
            &mut self.db,
            cx,
            &self.context,
            allowed,
            reason.to_string(),
            key,
            description,
            capability,
        )
        .await?)
    }

    /// Every setting recorded by `known_at` (the head when `None`), oldest
    /// first; a book without one needs a second person for each selection.
    pub fn bank_self_confirmations(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<(CommitSeq, Vec<BankSelfConfirmationRecorded>)> {
        self.query(cx, |db, book| {
            let at = match crate::subledger::admitted_at(db, book, capability, known_at)? {
                Ok(at) => at,
                Err(refusal) => return Ok(Err(refusal)),
            };
            Ok(Ok((at, native::bank_self_confirmations_at(db, book, at)?)))
        })
    }

    /// A retained import and every statement before it, latest first.
    async fn selected_import(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        manifest_oid: Oid,
        at: CommitSeq,
    ) -> Outcome<(VerifiedBankImport, Vec<BankImportWitness>)> {
        let import = match self
            .load_bank_import(cx, capability, manifest_oid, at)
            .await?
        {
            Ok(import) => import,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // The chain begins with the import itself.
        let chain = self
            .verify_bank_predecessors(cx, capability, &import, at)
            .await?;
        Ok(chain.map(|chain| (import, chain.into_iter().skip(1).collect())))
    }

    /// The publication witnesses of a retained import and of every statement
    /// before it, latest first, without the statements themselves.
    async fn witnessed_import_chain(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        manifest_oid: Oid,
        at: CommitSeq,
    ) -> Outcome<(BankImportWitness, Vec<BankImportWitness>)> {
        let (mut current, import) = match self
            .witnessed_bank_import(cx, capability, manifest_oid, at)
            .await?
        {
            Ok(import) => import,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut predecessors = Vec::new();
        while let Some(binding) = current.predecessor.clone() {
            if predecessors.len() >= fa_model::limits::MAX_BANK_PREDECESSOR_DEPTH {
                return Ok(Err(chain_bound()));
            }
            let (manifest, witness) = match self
                .witnessed_bank_import(cx, capability, binding.manifest_oid, at)
                .await?
            {
                Ok(previous) => previous,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if let Err(refusal) = current.verify_predecessor(&witness) {
                return Ok(Err(refusal));
            }
            predecessors.push(witness);
            current = manifest;
        }
        Ok(Ok((import, predecessors)))
    }

    async fn line_documents(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        manifest: &BankImportManifest,
        positions: &[usize],
    ) -> Outcome<Vec<Document>> {
        let mut documents = Vec::with_capacity(positions.len());
        for position in positions {
            let oid = manifest.line_oids[*position];
            match self.full_bank_document(cx, capability, oid).await? {
                Ok(document) => documents.push(document),
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        Ok(Ok(documents))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn many_open_lines_share_the_work_of_one() {
        assert_eq!(combination_limit(0), MAX_COMBINATION_CANDIDATES);
        assert_eq!(combination_limit(1), MAX_COMBINATION_CANDIDATES);
        for lines in [2, 7, 64, MAX_BANK_LINES] {
            let limit = combination_limit(lines);
            assert!(limit >= 20, "{lines} lines may combine only {limit} legs");
            assert!((2 * lines) << (limit / 2) <= COMBINATION_WORK);
        }
    }
}
