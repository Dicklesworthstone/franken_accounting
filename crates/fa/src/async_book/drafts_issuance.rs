use asupersync::fs::Vfs;
use fa_journal::KernelError;
use fa_time::DateDay;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::AsyncBook;
use crate::book::{BookError, Outcome};

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    fn draft_request(
        &self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        effective_date: DateDay,
        description: &str,
    ) -> Result<fa_journal::DraftRequest, BookError> {
        Ok(fa_journal::DraftRequest {
            capability,
            effective_date,
            description: self.seal_text(cx, description)?,
        })
    }

    /// Open the draft `name` owned by the capability's holder (plan §15.2,
    /// fa-s7x): an intent log that touches trunk only when promoted.
    pub async fn open_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::DraftRecorded> {
        let req = self.draft_request(cx, capability, effective_date, description)?;
        Ok(fa_journal::open_draft(&mut self.db, cx, &self.context, name, req).await?)
    }

    /// Rehearse `intent` and journal it into the open draft `name`.
    pub async fn plan_into_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        intent: fa_journal::PostIntent,
    ) -> Outcome<fa_journal::DraftPlanned> {
        let date = intent.proposal().effective_date;
        let description = format!("plan into draft {name}");
        let req = self.draft_request(cx, capability, date, &description)?;
        Ok(fa_journal::plan_into_draft(&mut self.db, cx, &self.context, name, intent, req).await?)
    }

    /// Retain a reviewed allocation and its independent balance witness.
    pub async fn plan_balance_allocation_into_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        intent: fa_journal::PostIntent,
        source: fa_journal::allocation::BalanceSource,
    ) -> Outcome<fa_journal::DraftPlanned> {
        let date = intent.proposal().effective_date;
        let description = format!("plan into draft {name}");
        let req = self.draft_request(cx, capability, date, &description)?;
        Ok(fa_journal::draft::plan_balance_allocation_into_draft(
            &mut self.db,
            cx,
            &self.context,
            name,
            intent,
            req,
            source,
        )
        .await?)
    }

    /// Append a complete ordered batch as one draft Plan record. A refusal
    /// records none of its members; promotion preserves all reviewed effects.
    pub async fn plan_batch_into_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        batch: fa_journal::PostBatch,
    ) -> Outcome<fa_journal::DraftPlanned> {
        let date = batch.members()[0].proposal().effective_date;
        let description = format!("plan batch into draft {name}");
        let req = self.draft_request(cx, capability, date, &description)?;
        Ok(
            fa_journal::plan_batch_into_draft(&mut self.db, cx, &self.context, name, batch, req)
                .await?,
        )
    }

    /// Stage fresh FX adjustments only while the complete reviewed inventory
    /// still applies. An exact retry returns its retained draft receipt.
    pub async fn plan_fx_close_batch_into_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        batch: fa_journal::PostBatch,
        selected: &[crate::PreparedFxRevaluation],
    ) -> Outcome<fa_journal::DraftPlanned> {
        let date = batch.members()[0].proposal().effective_date;
        let description = format!("plan batch into draft {name}");
        let req = self.draft_request(cx, capability, date, &description)?;
        Ok(fa_journal::draft::plan_fx_close_batch_into_draft(
            &mut self.db,
            cx,
            &self.context,
            name,
            batch,
            req,
            selected,
        )
        .await?)
    }

    /// Retain a reviewed Reversal and Replacement as one indivisible draft
    /// operation. The draft must be empty; both members are revalidated and
    /// published together by an independent promoter.
    pub async fn plan_correction_into_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        reversal: fa_journal::PostIntent,
        replacement: fa_journal::PostIntent,
    ) -> Outcome<fa_journal::DraftPlanned> {
        let date = reversal.proposal().effective_date;
        let description = format!("plan correction pair into draft {name}");
        let req = self.draft_request(cx, capability, date, &description)?;
        Ok(fa_journal::plan_correction_into_draft(
            &mut self.db,
            cx,
            &self.context,
            name,
            reversal,
            replacement,
            req,
        )
        .await?)
    }

    /// Admit an exact draft reversal's source and effects without returning
    /// its payload or publishing a journal change. The exclusive handle is
    /// required to open the substrate transaction; the kernel always aborts it.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_draft_reversal_source(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        name: &str,
        vid: VId,
        effective_date: Option<DateDay>,
        effective_period: Option<&str>,
    ) -> Outcome<bool> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        query.with_restriction(|| {
            Ok(fa_journal::draft::admit_reversal_source(
                &mut self.db,
                cx,
                &self.context,
                capability,
                name,
                vid,
                effective_date,
                effective_period,
            )?)
        })
    }

    /// Admit and read an exact draft reversal's source entry under the confined
    /// draft's current `Post` capability. Decodes the source entry only after
    /// [`Self::admit_draft_reversal_source`] admits its complete footprint and
    /// derived reversal effects.
    #[allow(clippy::too_many_arguments)]
    pub fn read_draft_reversal_source(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        name: &str,
        vid: VId,
        effective_date: Option<DateDay>,
        effective_period: Option<&str>,
    ) -> Outcome<Option<fa_model::Entry>> {
        let admitted = match self.admit_draft_reversal_source(
            cx,
            capability,
            name,
            vid,
            effective_date,
            effective_period,
        )? {
            Ok(admitted) => admitted,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if !admitted {
            return Ok(Ok(None));
        }
        Ok(Ok(self.read_entry(cx, vid)?.map(|(entry, _)| entry)))
    }

    /// Rehearse this owner's retained draft members without publishing them.
    /// Returns their resolved entries, or `None` for an empty open draft.
    pub async fn preview_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<Option<fa_journal::DraftPreview>> {
        Ok(fa_journal::preview_draft(&mut self.db, cx, &self.context, capability, name).await?)
    }

    /// Original resolved draft entries for dependent request construction.
    /// Retained targets remain readable by the owner after discard or drift;
    /// preparing a new append still revalidates the complete draft.
    pub async fn draft_entries(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<Vec<fa_model::Entry>> {
        Ok(fa_journal::draft_entries(&mut self.db, cx, &self.context, capability, name).await?)
    }

    /// Replay the draft's intents to trunk in one batch under a promoter
    /// holding `approve` who is not its owner.
    pub async fn promote_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::DraftPromoted> {
        let req = self.draft_request(cx, capability, effective_date, description)?;
        Ok(fa_journal::promote_draft(&mut self.db, cx, &self.context, name, req).await?)
    }

    /// Require the exact source digest from the draft diff or bank review.
    /// The independent approver must also hold whole-book read authority.
    pub async fn promote_reviewed_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
        expected_source: [u8; 32],
    ) -> Outcome<fa_journal::DraftPromoted> {
        let req = self.draft_request(cx, capability, effective_date, description)?;
        Ok(fa_journal::draft::promote_reviewed_draft(
            &mut self.db,
            cx,
            &self.context,
            name,
            req,
            expected_source,
        )
        .await?)
    }

    /// Close the open draft `name` without promoting it.
    pub async fn discard_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        effective_date: DateDay,
        description: &str,
    ) -> Outcome<fa_journal::DraftRecorded> {
        let req = self.draft_request(cx, capability, effective_date, description)?;
        Ok(fa_journal::discard_draft(&mut self.db, cx, &self.context, name, req).await?)
    }

    /// Pre-observation base admission for `promote_draft` (`FA-INV-10`,
    /// `fa-0hs4.24`).
    pub fn admit_draft_promote(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<()> {
        self.query(cx, |db, context| {
            Ok(fa_journal::admit_promote(db, context, capability, name)?)
        })
    }

    /// Admit and read the draft `name` (`FA-INV-10`, `fa-0hs4.24`).
    pub fn draft_admitted(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<Option<fa_journal::DraftView>> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_draft_admitted(
                db,
                &cx.query(),
                context,
                capability,
                name,
            )?)
        })
    }

    /// Admit and list drafts visible to `capability` (`FA-INV-10`, `fa-0hs4.24`).
    pub fn drafts_admitted(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
    ) -> Outcome<Vec<fa_journal::DraftView>> {
        self.query(cx, |db, context| {
            Ok(fa_journal::list_drafts_admitted(
                db,
                &cx.query(),
                context,
                capability,
            )?)
        })
    }

    /// The draft `name` as its records state it.
    pub fn draft(
        &self,
        cx: &PurposeContexts,
        name: &str,
    ) -> Result<Option<fa_journal::DraftView>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::read_draft(db, &cx.query(), context, name)?)
        })
    }

    /// Every draft of the book.
    pub fn drafts(&self, cx: &PurposeContexts) -> Result<Vec<fa_journal::DraftView>, BookError> {
        self.query(cx, |db, context| {
            Ok(fa_journal::list_drafts(db, &cx.query(), context)?)
        })
    }

    /// The issuance `certificate` records for `period` to `issued_to` (plan
    /// §12.5, bead fa-wrrw), judged after `close` and whole-book `read` are
    /// admitted (doctrine 8): the certificate must be retained in this book
    /// and be a trunk statement certificate whose columns report `period`,
    /// which may be omitted when it reports exactly one. The ordinal is
    /// assigned when the issuance is planned.
    async fn statement_issuance(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        certificate: &[u8; 32],
        period: Option<&str>,
        issued_to: fa_journal::IssuedTo,
        document: Option<fa_model::Oid>,
    ) -> Outcome<fa_journal::StatementIssuance> {
        use fa_journal::issuance::not_issuable;
        if let Err(r) = self.query(cx, |db, book| {
            Ok(fa_journal::issuance::admit(db, book, capability)?)
        })? {
            return Ok(Err(r));
        }
        let artifact = match self
            .read_report_artifact(cx, capability.holder(), capability, certificate)
            .await?
        {
            Ok(artifact) => artifact,
            Err(r) => return Ok(Err(r)),
        };
        let digest = fa_journal::evidence::hex(certificate);
        if artifact.family() == crate::ReportArtifactFamily::Native {
            let source = artifact.source_certificate();
            let Some(selection) = source
                .selection
                .statement_metadata()
                .map_err(KernelError::from)?
            else {
                return Ok(Err(not_issuable(format!(
                    "certificate {digest} certifies a {} report, not a supported native or functional statement",
                    source.selection.output_format()
                ))));
            };
            if source.book_id != self.context.book_id || source.branch_id != fa_model::Id128::TRUNK
            {
                return Ok(Err(not_issuable(format!(
                    "certificate {digest} does not certify this book's trunk"
                ))));
            }
            let period = match (period, selection.periods) {
                (Some(p), periods) if periods.iter().any(|q| q == p) => p.to_string(),
                (Some(p), periods) => {
                    return Ok(Err(not_issuable(format!(
                        "certificate {digest} reports {}, not period `{p}` (a comparative column is not what a statement reports)",
                        periods.join(", ")
                    ))));
                }
                (None, [only]) => only.clone(),
                (None, periods) => {
                    return Ok(Err(not_issuable(format!(
                        "certificate {digest} reports {} periods ({}); name the one issued with --for",
                        periods.len(),
                        periods.join(", ")
                    ))));
                }
            };
            return Ok(Ok(fa_journal::StatementIssuance {
                book_id: self.context.book_id,
                period,
                ordinal: 0,
                definition_digest: selection.definition_digest,
                definition_name: selection.definition_name.to_string(),
                definition_version: selection.definition_version,
                certificate: *certificate,
                certified_at: source.known_at,
                issued_to,
                document,
            }));
        }
        if matches!(
            artifact.family(),
            crate::ReportArtifactFamily::CashFlow
                | crate::ReportArtifactFamily::PolicyCashFlow
                | crate::ReportArtifactFamily::SplitCashFlow
                | crate::ReportArtifactFamily::IndirectCashFlow
                | crate::ReportArtifactFamily::EquityRollForward
        ) {
            let bytes = match artifact.canonical_bytes() {
                Ok(bytes) => bytes,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let binding = match fa_journal::close_run::parse_supplementary_statement_certificate(
                &bytes,
            ) {
                Ok(Some(binding)) => binding,
                Ok(None) => {
                    return Ok(Err(not_issuable(format!(
                        "certificate {digest} is a {} certificate, not an issuable financial statement",
                        artifact.family().name()
                    ))));
                }
                Err(refusal) => return Ok(Err(refusal)),
            };
            if binding.digest != *certificate
                || binding.book_id != self.context.book_id
                || binding.branch_id != fa_model::Id128::TRUNK
            {
                return Ok(Err(not_issuable(format!(
                    "certificate {digest} does not certify this book's trunk"
                ))));
            }
            let selected_period = match (period, binding.income_periods.as_deref()) {
                (Some(p), _) => p.to_string(),
                (None, Some([only])) => only.clone(),
                (None, _) => {
                    return Ok(Err(not_issuable(format!(
                        "certificate {digest} ({}) covers {}..={}; name the period issued with --for",
                        binding.definition_name,
                        binding.effective_from.render(),
                        binding.effective_through.render()
                    ))));
                }
            };
            let period_row = match self.query(cx, |db, book| {
                Ok(fa_journal::period_creation::canonical_period_at(
                    db,
                    book,
                    &selected_period,
                    binding.certified_at,
                )?)
            })? {
                Some(row) => row,
                None => {
                    return Ok(Err(not_issuable(format!(
                        "period `{selected_period}` does not exist at certificate {digest}'s certified prefix {}",
                        binding.certified_at.0
                    ))));
                }
            };
            let matched = match fa_journal::close_run::supplementary_period_matches(
                &self.context,
                &period_row,
                &binding,
            ) {
                Ok(matched) => matched,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if !matched {
                return Ok(Err(not_issuable(format!(
                    "certificate {digest} ({}) covers {}..={} and does not match period `{selected_period}`",
                    binding.definition_name,
                    binding.effective_from.render(),
                    binding.effective_through.render()
                ))));
            }
            return Ok(Ok(fa_journal::StatementIssuance {
                book_id: self.context.book_id,
                period: selected_period,
                ordinal: 0,
                definition_digest: binding.definition_digest,
                definition_name: binding.definition_name.to_string(),
                definition_version: binding.definition_version,
                certificate: *certificate,
                certified_at: binding.certified_at,
                issued_to,
                document,
            }));
        }
        Ok(Err(not_issuable(format!(
            "certificate {digest} is a {} certificate, not a statement certificate",
            artifact.family().name()
        ))))
    }

    /// The retained trunk statement certificate `digest` of this book, read
    /// under `capability`'s whole-book `read` (fa-wrrw), preserving its complete
    /// selection, or `Ok(Err(why))` saying what it is instead.
    async fn trunk_statement(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        digest: &[u8; 32],
    ) -> Outcome<Result<crate::ReportCertificate, String>> {
        let artifact = match self
            .read_report_artifact(cx, capability.holder(), capability, digest)
            .await?
        {
            Ok(artifact) => artifact,
            Err(r) => return Ok(Err(r)),
        };
        let hex = fa_journal::evidence::hex(digest);
        if artifact.family() != crate::ReportArtifactFamily::Native {
            return Ok(Ok(Err(format!(
                "certificate {hex} is a {} certificate, not a statement certificate",
                artifact.family().name()
            ))));
        }
        let source = artifact.source_certificate();
        if source
            .selection
            .statement_metadata()
            .map_err(KernelError::from)?
            .is_none()
        {
            return Ok(Ok(Err(format!(
                "certificate {hex} certifies a {} report, not a supported native or functional statement",
                source.selection.output_format()
            ))));
        }
        if source.book_id != self.context.book_id || source.branch_id != fa_model::Id128::TRUNK {
            return Ok(Ok(Err(format!(
                "certificate {hex} does not certify this book's trunk"
            ))));
        }
        Ok(Ok(Ok(source.clone())))
    }

    /// Where `AS ISSUED TO <audience>` pins `period`'s reads (plan §7.4,
    /// bead fa-wrrw): the period's first issuance to `audience`, whose
    /// `certified_at` is the coordinate.
    pub fn issued_to(
        &self,
        cx: &PurposeContexts,
        period: &str,
        audience: fa_journal::IssuedTo,
    ) -> Outcome<fa_journal::IssuanceRecord> {
        self.query(cx, |db, book| {
            Ok(fa_journal::first_issued_to(db, book, period, audience)?)
        })
    }

    /// Where `AS REPORTED IN <certificate>` pins `period`'s reads (plan §7.4,
    /// bead fa-wrrw): the known-at of the retained trunk statement
    /// certificate `certificate`, which must report `period` in one of its
    /// columns (current or comparative). Whole-book `read` is admitted
    /// before the certificate is read.
    pub async fn reported_in(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        certificate: &[u8; 32],
        period: &str,
    ) -> Outcome<CommitSeq> {
        self.reported_statement(cx, capability, certificate, period)
            .await
            .map(|result| result.map(|source| source.known_at))
    }

    /// The exact retained question behind `AS REPORTED IN`, including an
    /// approved custom activation, comparative columns and presentation law.
    /// Current whole-book authority is checked before reading the artifact.
    pub async fn reported_statement(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        certificate: &[u8; 32],
        period: &str,
    ) -> Outcome<crate::ReportCertificate> {
        use fa_journal::issuance::not_reported_in;
        let source = match self.trunk_statement(cx, capability, certificate).await? {
            Ok(Ok(found)) => found,
            Ok(Err(why)) => return Ok(Err(not_reported_in(why))),
            Err(r) => return Ok(Err(r)),
        };
        let selection = source
            .selection
            .statement_metadata()
            .map_err(KernelError::from)?
            .ok_or_else(|| KernelError::Corrupt("reported statement metadata vanished".into()))?;
        let columns: Vec<&str> = selection
            .periods
            .iter()
            .chain(selection.comparative)
            .map(String::as_str)
            .collect();
        if !columns.contains(&period) {
            return Ok(Err(not_reported_in(format!(
                "certificate {} reports {}, not period `{period}`",
                fa_journal::evidence::hex(certificate),
                columns.join(", ")
            ))));
        }
        Ok(Ok(source))
    }

    /// Admit `capability` for statement issuance (`IssuanceControl::Issue`)
    /// before observing control dates, ticks, or period state (doctrine 8).
    pub fn admit_statement_issuance(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        self.query(cx, |db, book| {
            Ok(fa_journal::issuance::admit(db, book, capability)?)
        })
    }

    /// Plan the issuance of the retained statement certificate `certificate`
    /// for `period` to `issued_to` (plan §12.5, Appendix B `IssueStatements`,
    /// bead fa-wrrw): the period's next ordinal and a once-sealed
    /// description. Nothing is written; an approver who is not the planner
    /// approves the plan's proposal digest, and [`Self::issue_statements`]
    /// commits the same plan.
    #[allow(clippy::too_many_arguments)]
    pub async fn plan_statement_issuance(
        &self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        certificate: &[u8; 32],
        period: Option<&str>,
        issued_to: fa_journal::IssuedTo,
        document: Option<fa_model::Oid>,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::IssuancePlan> {
        let issuance = match self
            .statement_issuance(cx, capability, certificate, period, issued_to, document)
            .await?
        {
            Ok(issuance) => issuance,
            Err(r) => return Ok(Err(r)),
        };
        let description = self.seal_text(
            cx,
            &format!(
                "issue {} for {} to {}",
                issuance.definition_name,
                issuance.period,
                issued_to.name()
            ),
        )?;
        self.query(cx, |db, book| {
            Ok(fa_journal::plan_issuance(
                db,
                book,
                capability,
                issuance,
                effective_date,
                idempotency_key,
                description,
            )?)
        })
    }

    /// Commit `plan` under `capability` and `approvals` (plan §12.5, bead
    /// fa-wrrw). The plan's issuance is derived again from its certificate
    /// first, so a plan that names a certificate, coordinate or definition
    /// the certificate does not hold is refused before the kernel sees it.
    pub async fn issue_statements(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        plan: fa_journal::IssuancePlan,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<fa_journal::StatementsIssued> {
        let planned = &plan.issuance;
        let mut derived = match self
            .statement_issuance(
                cx,
                capability,
                &planned.certificate,
                Some(&planned.period),
                planned.issued_to,
                planned.document,
            )
            .await?
        {
            Ok(issuance) => issuance,
            Err(r) => return Ok(Err(r)),
        };
        derived.ordinal = planned.ordinal;
        if &derived != planned {
            return Ok(Err(fa_journal::issuance::not_issuable(format!(
                "the plan's issuance does not match certificate {}: it states another definition or coordinate",
                fa_journal::evidence::hex(&planned.certificate)
            ))));
        }
        Ok(fa_journal::issue_statements(
            &mut self.db,
            cx,
            &self.context,
            capability,
            plan,
            approvals,
        )
        .await?)
    }

    /// Every statement issuance of `period`, by ordinal, or of the book, by
    /// period then ordinal.
    pub fn statement_issuances(
        &self,
        cx: &PurposeContexts,
        period: Option<&str>,
    ) -> Result<Vec<fa_journal::IssuanceRecord>, BookError> {
        self.query(cx, |db, book| {
            Ok(match period {
                Some(period) => fa_journal::issuances(db, book, period)?,
                None => fa_journal::list_issuances(db, book)?,
            })
        })
    }
}
