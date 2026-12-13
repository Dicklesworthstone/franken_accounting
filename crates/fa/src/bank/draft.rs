//! Reuse the same registered instrument, canonical parser and matcher for
//! draft custody as for a supplied preview. Only an authorized Docket import
//! can create the statement documents used for native confirmation.

use super::*;
use fa_journal::draft::bank::{BankInput, MAX_XML_BYTES};

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    async fn draft_destination(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        name: &str,
        instrument: &str,
    ) -> Outcome<(VId, BankImportTarget)> {
        let admitted = self.query(cx, |db, book| {
            Ok(fa_journal::draft::bank::admit_input(
                db, cx, book, capability, name,
            )?)
        })?;
        if let Err(refusal) = admitted {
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
