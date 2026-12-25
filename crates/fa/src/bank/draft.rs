//! Reuse the same registered instrument, canonical parser and matcher for
//! draft custody as for a supplied preview. Only an authorized Docket import
//! can create the statement documents used for native confirmation.

use super::*;
use fa_journal::draft::bank::{BankInput, MAX_XML_BYTES};

impl BankDraftMatchReview {
    /// Rank only isolated ambiguities. If two statement lines compete for
    /// even one eligible leg, the order in which the pinned matcher consumed
    /// candidates could hide an alternative from the second line.
    pub fn date_suggestions(&self) -> Result<Vec<BankDraftSuggestion>, BookError> {
        let report = &self.rehearsed;
        let window = i32::try_from(report.date_window_days)
            .map_err(|_| corrupt("invalid draft bank date window"))?;
        let mut suggestions = Vec::new();
        for (index, eligible) in self.comparison.eligibility.iter().enumerate() {
            if eligible.cash_legs < 2 || eligible.competing_lines {
                continue;
            }
            let line = report
                .lines
                .get(index)
                .ok_or_else(|| corrupt("missing bank line"))?;
            let pinned = report
                .proposals
                .get(index)
                .ok_or_else(|| corrupt("missing bank proposal"))?;
            // The pinned card already holds the full unoccupied candidate
            // set for this isolated line. Reuse its original ordinals, so a
            // claim elsewhere cannot renumber or reintroduce a cash leg.
            if pinned.decision_card.candidates.len() != eligible.cash_legs {
                return Err(corrupt("incomplete candidate set for isolated bank line"));
            }
            let mut choices = Vec::with_capacity(eligible.cash_legs);
            for choice in &pinned.decision_card.candidates {
                let leg = usize::try_from(choice.parameter)
                    .ok()
                    .and_then(|i| report.candidates.get(i))
                    .ok_or_else(|| corrupt("invalid review candidate ordinal"))?;
                if i128::from(leg.candidate.entry_ordinal) != choice.parameter {
                    return Err(corrupt("renumbered review candidate"));
                }
                choices.push(&leg.candidate);
            }
            let Some(ranked) = fa_policy::bank_matching::suggest_closest_bank_leg(
                line,
                pinned,
                &choices,
                report.decision_epoch,
                window,
            )
            .map_err(|e| corrupt(e.to_string()))?
            else {
                continue;
            };
            let selected = ranked
                .matched_entry_ordinal
                .and_then(|n| usize::try_from(n).ok())
                .and_then(|i| report.candidates.get(i))
                .ok_or_else(|| corrupt("missing advisory cash leg"))?;
            let days = line
                .booking_date
                .0
                .abs_diff(selected.candidate.effective_date.0);
            let digest = domain_digest(
                b"fa:draft-bank-date-suggestion:v1",
                &[
                    &self.proposal_digest(index)?,
                    &ranked.oid().map_err(|e| corrupt(e.to_string()))?.0,
                    &selected.leg_ordinal.to_le_bytes(),
                ],
            );
            suggestions.push(BankDraftSuggestion {
                line_ordinal: line.line_ordinal,
                entry_ref: selected.candidate.entry_ref,
                leg_ordinal: selected.leg_ordinal,
                candidate_ordinal: selected.candidate.entry_ordinal,
                date_delta_days: days,
                decision_card: ranked.decision_card,
                suggestion_digest: digest,
            });
        }
        Ok(suggestions)
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Whether the holder may add bank records to their open draft `name`.
    pub fn admit_draft_bank(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
    ) -> Outcome<()> {
        self.query(cx, |db, book| {
            let view = fa_journal::draft::bank::admit_input(db, cx, book, capability, name)?;
            Ok(view.map(|_| ()))
        })
    }

    async fn draft_destination(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        instrument: &str,
    ) -> Outcome<(VId, BankImportTarget)> {
        if let Err(refusal) = self.admit_draft_bank(cx, capability, name)? {
            return Ok(Err(refusal));
        }
        Ok(self
            .bank_target(cx, capability, instrument, None)
            .await?
            .map(|(_, bank, target)| (bank.vid, target)))
    }

    /// Preflight before receiving the source file or reading stdin.
    pub async fn draft_bank_target(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        instrument: &str,
    ) -> Outcome<BankImportTarget> {
        Ok(self
            .draft_destination(cx, capability, name, instrument)
            .await?
            .map(|(_, target)| target))
    }

    /// Bind the original upload to one draft without publishing documents.
    pub async fn plan_bank_statement(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        instrument: &str,
        request: BankImportRequest,
    ) -> Outcome<(fa_journal::DraftRecorded, BankImportManifest)> {
        let (instrument, target) = match self
            .draft_destination(cx, capability, name, instrument)
            .await?
        {
            Ok(target) => target,
            Err(r) => return Ok(Err(r)),
        };
        if target.account != request.account {
            return Ok(Err(instrument_refusal(
                "the draft instrument mirrors a different ledger account",
            )));
        }
        if request.format != BankFormat::Camt053
            || request.previous_manifest.is_some()
            || request.bytes.len() > MAX_XML_BYTES
        {
            return Ok(Err(intake_error(format!(
                "draft intake requires unlinked CAMT.053 up to {MAX_XML_BYTES} bytes"
            ))));
        }
        let policy = EvidencePolicy::embedded()?;
        let book = self.context().clone();
        let source = match statement_document(
            book.book_id,
            capability,
            request.format,
            request.bytes,
            &policy,
        )? {
            Ok(source) => source,
            Err(r) => return Ok(Err(r)),
        };
        let parsed = match BankInterpretation::parse(
            &book,
            &source,
            request.format,
            target.account,
            None,
            None,
            &policy,
        )? {
            Ok(parsed) => parsed,
            Err(r) => return Ok(Err(r)),
        };
        if parsed.manifest.unit != target.unit {
            return Ok(Err(instrument_currency_refusal()));
        }
        if request
            .expected_manifest
            .is_some_and(|oid| oid != parsed.manifest_document.oid())
        {
            return Ok(Err(manifest_conflict()));
        }
        let Ok(text) = core::str::from_utf8(&source.bytes) else {
            return Ok(Err(intake_error("draft CAMT.053 requires UTF-8")));
        };
        let req = fa_journal::DraftRequest {
            capability: capability.clone(),
            effective_date: parsed.manifest.statement_date,
            description: self.seal_text(cx, "Draft CAMT.053 source")?,
        };
        let input = BankInput {
            instrument,
            manifest: &parsed.manifest,
            xml: self.seal_text(cx, text)?,
        };
        let recorded =
            fa_journal::draft::bank::append(&mut self.db, cx, &book, req, name, input).await?;
        Ok(recorded.map(|record| (record, parsed.manifest)))
    }
}

impl crate::Book {
    /// A reviewer can start from the draft name alone. Resolve the optional
    /// instrument and the sealed source at one prefix, then replay exactly
    /// that selection through the same checks as an explicit receipt.
    pub fn review_unique_draft_statement(
        &mut self,
        capability: &Capability,
        name: &str,
        instrument: Option<&str>,
        known_at: Option<CommitSeq>,
        date_window_days: u32,
    ) -> Outcome<BankDraftMatchReview> {
        if let Err(r) = fa_journal::draft::bank::admit_disclosure(capability)? {
            return Ok(Err(r));
        }
        let (at, inventory) = match self.bank_review_instruments(capability, known_at)? {
            Ok(snapshot) => snapshot,
            Err(r) => return Ok(Err(r)),
        };
        let filter = match instrument
            .map(|code| unique_bank(&inventory, code))
            .transpose()
        {
            Ok(bank) => bank.map(|row| row.vid),
            Err(r) => return Ok(Err(r)),
        };
        let draft = fa_journal::DraftRehearsalRequest {
            name: name.to_owned(),
            known_at: at,
        };
        let (vid, manifest_oid) = match self.unique_draft_bank_source(capability, &draft, filter)? {
            Ok(selection) => selection,
            Err(r) => return Ok(Err(r)),
        };
        let Some(bank) = inventory.instruments.get(&vid) else {
            return Ok(Err(instrument_refusal(
                "the sealed statement's instrument is absent at the selected prefix",
            )));
        };
        self.review_sealed_bank_statement(
            capability,
            name,
            &bank.code,
            BankMatchRequest {
                manifest_oid,
                known_at: Some(at),
                date_window_days,
            },
        )
    }

    /// Authenticate the source record and reproduce every parsed line from
    /// the sealed original. There is no fallback to a book-level Document.
    pub fn review_sealed_bank_statement(
        &mut self,
        capability: &Capability,
        name: &str,
        instrument: &str,
        request: BankMatchRequest,
    ) -> Outcome<BankDraftMatchReview> {
        if let Err(r) = fa_journal::draft::bank::admit_disclosure(capability)? {
            return Ok(Err(r));
        }
        let (at, bank) = match self.bank_preview_target(capability, instrument, request.known_at)? {
            Ok(target) => target,
            Err(r) => return Ok(Err(r)),
        };
        let draft = fa_journal::DraftRehearsalRequest {
            name: name.to_owned(),
            known_at: at,
        };
        let (record, bytes) = match self.read_draft_bank_source(
            capability,
            &draft,
            bank.vid,
            request.manifest_oid,
        )? {
            Ok(source) => source,
            Err(r) => return Ok(Err(r)),
        };
        let input = BankPreviewRequest {
            format: BankFormat::Camt053,
            bytes,
            csv_layout: None,
            date_window_days: request.date_window_days,
            previous_manifest: None,
            replay: Some(BankPreviewReplay {
                known_at: at,
                manifest_oid: request.manifest_oid,
            }),
        };
        Ok(self
            .review_draft_bank_input(capability, name, instrument, input)?
            .map(|mut review| {
                review.supplied = false;
                review.draft_source = Some(record);
                review
            }))
    }
}
