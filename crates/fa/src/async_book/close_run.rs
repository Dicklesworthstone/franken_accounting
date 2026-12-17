use asupersync::fs::Vfs;
use fa_journal::KernelError;
use fgdb::Database;
use fgdb_types::CommitSeq;
use fgdb_types::context::PurposeContexts;

use super::AsyncBook;
use crate::book::{BookKeys, Entropy, Outcome};

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Admit a selected task or combined close from declaration/state metadata
    /// before any native history is hydrated. Historical status and exact
    /// completed receipts do not acquire fresh bank-verification requirements.
    pub(crate) fn admit_close_run_bank_sources(
        &self,
        cx: &PurposeContexts,
        name: &str,
        task: Option<&str>,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        self.query(cx, |db, book| {
            Ok(fa_journal::close_run::admit_close_run_bank_sources(
                db, book, capability, name, task, known_at,
            )?)
        })
    }

    async fn prepare_close_history(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        writing: bool,
    ) -> Outcome<()> {
        self.prepare_close_history_at(cx, capability, writing, None)
            .await
    }

    async fn prepare_close_history_at(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        writing: bool,
        known_at: Option<CommitSeq>,
    ) -> Outcome<()> {
        let reach = fa_policy::Reach {
            observes: known_at.map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
            ..fa_policy::Reach::whole_book(true)
        };
        if let Err(denial) = fa_policy::reach(capability, &reach, None) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if writing {
            return self
                .prepare_source_history(
                    cx,
                    capability.holder(),
                    capability,
                    fa_policy::Op::Close,
                    &[],
                )
                .await;
        }
        if let Err(denial) =
            fa_policy::admit_read(capability, capability.holder(), self.context.book_id)
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|_| ()))
        })? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await? {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::policy::current_at(db, book, capability)?.map(|_| ()))
        })
    }

    /// Replay one retained review after current whole-book Read and Close
    /// admission. The caller supplies the certificate identity, never its
    /// result: both the native trunk and the complete scratch output replay.
    async fn replay_close_draft(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        digest: &[u8; 32],
        period: &str,
    ) -> Outcome<(fa_journal::DraftRehearsalSource, Vec<fa_model::EntryRef>)> {
        use crate::draft_review::invalid;
        let artifact = match self
            .read_report_artifact(cx, capability.holder(), capability, digest)
            .await?
        {
            Ok(artifact) => artifact,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if artifact.family() != crate::ReportArtifactFamily::DraftDiff {
            return Ok(Err(invalid(
                "a close draft task requires a retained draft diff certificate",
            )));
        }
        let bytes = match artifact.canonical_bytes() {
            Ok(bytes) => bytes,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let certificate = match crate::DraftDiffCertificate::decode(&bytes) {
            Ok(certificate) => certificate,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.replay_close_certificate(cx, capability, &certificate, digest, period)
            .await
    }

    async fn replay_close_certificate(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        certificate: &crate::DraftDiffCertificate,
        digest: &[u8; 32],
        period: &str,
    ) -> Outcome<(fa_journal::DraftRehearsalSource, Vec<fa_model::EntryRef>)> {
        use crate::draft_review::{check_replay, invalid};
        if certificate.digest() != digest
            || certificate.period() != period
            || certificate.source().body.book_id != self.context.book_id
        {
            return Ok(Err(invalid(
                "the draft review does not select this exact book, certificate and close period",
            )));
        }
        let keys = BookKeys::generate(&self.entropy)?;
        let target = Database::open_memory(&cx.commit(), keys.inner.clone()).await?;
        let entropy = match &self.entropy {
            Entropy::Production(_) => Entropy::production(),
            Entropy::Deterministic(_) => {
                let mut seed = [0; 8];
                self.entropy.fill(&mut seed)?;
                Entropy::deterministic(u64::from_le_bytes(seed))
            }
        };
        let (scratch, rehearsal) = match self
            .rehearse_draft_into(
                cx,
                target,
                &keys,
                capability,
                fa_journal::DraftRehearsalRequest {
                    name: certificate.name().into(),
                    known_at: certificate.known_at(),
                },
                entropy,
            )
            .await?
        {
            Ok(rehearsal) => rehearsal,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let trunk = match self.replay_report(cx, certificate.trunk())? {
            Ok(crate::ReportOutput::TrialBalance(trunk)) => trunk,
            Ok(_) => return Ok(Err(invalid("draft source replay is not a trial balance"))),
            Err(refusal) => return Ok(Err(refusal)),
        };
        let draft = scratch.trial_balance_at(cx, &[period.to_string()], None)?;
        let report = match check_replay(certificate, &rehearsal, &trunk, &draft) {
            Ok(report) => report,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok((rehearsal.source, report.entries)))
    }

    /// Resolve retained reviews and execute their complete historical replay
    /// before creating one immutable close graph. No monetary task runs here.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_close_run(
        &mut self,
        cx: &PurposeContexts,
        capability: fa_journal::Capability,
        name: &str,
        period: &str,
        tasks: Vec<crate::ReviewedCloseTask>,
        description: &str,
    ) -> Outcome<fa_journal::close_run::CloseRunView> {
        let definition = match self
            .reviewed_close_definition(cx, &capability, name, period, tasks, &[])
            .await?
        {
            Ok(definition) => definition,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::create_close_run(
            &mut self.db,
            cx,
            &self.context,
            &definition,
            &capability,
            description,
        )
        .await?)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn preflight_close_run(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        name: &str,
        period: &str,
        tasks: Vec<crate::ReviewedCloseTask>,
        description: &str,
        reviews: &[crate::DraftDiffCertificate],
    ) -> Outcome<()> {
        let definition = match self
            .reviewed_close_definition(cx, capability, name, period, tasks, reviews)
            .await?
        {
            Ok(definition) => definition,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let digests: Vec<_> = reviews.iter().map(|review| *review.digest()).collect();
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::close_run::preflight_close_run(
            &mut self.db,
            cx,
            &self.context,
            &definition,
            capability,
            description,
            &digests,
        )
        .await?)
    }

    /// Check issued statements at the opening basis. The caller has already
    /// admitted current whole-book Read and Close. On a retry the run's
    /// creation sequence selects the historical check; the journal still
    /// authenticates the opening and compares the complete request.
    async fn verify_close_open_issuances(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        name: &str,
        period: &str,
        ordinals: impl Iterator<Item = u32>,
    ) -> Outcome<()> {
        let mut ordinals = ordinals.peekable();
        if ordinals.peek().is_none() {
            return Ok(Ok(()));
        }
        let known_at = self.query(cx, |db, book| {
            let run = fa_model::ids::close_run_vid(book.book_id, name);
            let Some(row) = db.vertex(run).map_err(KernelError::from)? else {
                return Ok(None);
            };
            let basis = row.created_at.0.checked_sub(1).ok_or_else(|| {
                KernelError::Corrupt("the close run has no recorded opening basis".into())
            })?;
            Ok(Some(CommitSeq(basis)))
        })?;
        for ordinal in ordinals {
            if let Err(refusal) = self
                .verify_statement_issuance_checkpoint(cx, period, ordinal, known_at, capability)
                .await?
            {
                return Ok(Err(refusal));
            }
        }
        Ok(Ok(()))
    }

    async fn reviewed_close_definition(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_journal::Capability,
        name: &str,
        period: &str,
        tasks: Vec<crate::ReviewedCloseTask>,
        reviews: &[crate::DraftDiffCertificate],
    ) -> Outcome<fa_journal::CloseRunDefinition> {
        if tasks.iter().any(|task| {
            matches!(
                task.action,
                crate::ReviewedCloseAction::VerifyBankReconciliation { .. }
                    | crate::ReviewedCloseAction::VerifyBankInstrumentCoverage { .. }
            )
        }) && let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::Reconcile,
            "declaring a bank reconciliation close checkpoint",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.prepare_close_history(cx, capability, true).await? {
            return Ok(Err(refusal));
        }
        if tasks.is_empty() || tasks.len() > fa_model::limits::MAX_CLOSE_RUN_TASKS {
            return Ok(Err(crate::draft_review::invalid(format!(
                "a close graph needs 1..={} tasks (max_close_run_tasks={}); received {}",
                fa_model::limits::MAX_CLOSE_RUN_TASKS,
                fa_model::limits::MAX_CLOSE_RUN_TASKS,
                tasks.len(),
            ))));
        }
        let ordinals = tasks.iter().filter_map(|task| match task.action {
            crate::ReviewedCloseAction::RequireCurrentStatementIssuance { ordinal } => {
                Some(ordinal)
            }
            _ => None,
        });
        if let Err(refusal) = self
            .verify_close_open_issuances(cx, capability, name, period, ordinals)
            .await?
        {
            return Ok(Err(refusal));
        }
        let mut definition = fa_journal::CloseRunDefinition {
            name: name.into(),
            period: period.into(),
            tasks: Vec::with_capacity(tasks.len()),
        };
        for task in tasks {
            let action = match task.action {
                crate::ReviewedCloseAction::RequireCurrentStatementIssuance { ordinal } => {
                    fa_journal::CloseTaskAction::RequireCurrentStatementIssuance { ordinal }
                }
                crate::ReviewedCloseAction::VerifyYearEndClose { fiscal_year } => {
                    fa_journal::CloseTaskAction::VerifyYearEndClose { fiscal_year }
                }
                crate::ReviewedCloseAction::VerifyBankReconciliation { manifest_oid } => {
                    fa_journal::CloseTaskAction::VerifyBankReconciliation { manifest_oid }
                }
                crate::ReviewedCloseAction::VerifyBankInstrumentCoverage { manifest_oids } => {
                    fa_journal::CloseTaskAction::VerifyBankInstrumentCoverage { manifest_oids }
                }
                crate::ReviewedCloseAction::PeriodTransition(transition) => {
                    fa_journal::CloseTaskAction::PeriodTransition(transition)
                }
                crate::ReviewedCloseAction::PostRecurring { source_known_at } => {
                    let rehearsal = match self
                        .rehearse_recurring_close(cx, capability, period, source_known_at)
                        .await?
                    {
                        Ok(rehearsal) => rehearsal,
                        Err(refusal) => return Ok(Err(refusal)),
                    };
                    fa_journal::CloseTaskAction::PostRecurring {
                        source_known_at,
                        expected_entries: rehearsal.entries,
                    }
                }
                crate::ReviewedCloseAction::DraftCertificate(digest) => {
                    let reviewed = match reviews.iter().find(|review| review.digest() == &digest) {
                        Some(review) => {
                            self.replay_close_certificate(cx, capability, review, &digest, period)
                                .await?
                        }
                        None => {
                            self.replay_close_draft(cx, capability, &digest, period)
                                .await?
                        }
                    };
                    let (source, expected_entries) = match reviewed {
                        Ok(reviewed) => reviewed,
                        Err(refusal) => return Ok(Err(refusal)),
                    };
                    fa_journal::CloseTaskAction::PromoteDraft {
                        source,
                        certificate_digest: digest,
                        expected_entries,
                    }
                }
            };
            definition.tasks.push(fa_journal::CloseTaskDefinition {
                id: task.id,
                depends_on: task.depends_on,
                action,
            });
        }
        Ok(Ok(definition))
    }

    /// Journal an immutable close graph only after every supplied source and
    /// effect list agrees with the full replay of its retained certificate.
    pub async fn create_close_run(
        &mut self,
        cx: &PurposeContexts,
        definition: &fa_journal::close_run::CloseRunDefinition,
        capability: &fa_journal::Capability,
        description: &str,
    ) -> Outcome<fa_journal::close_run::CloseRunView> {
        if definition.tasks.iter().any(|task| {
            matches!(
                task.action,
                fa_journal::CloseTaskAction::VerifyBankReconciliation { .. }
                    | fa_journal::CloseTaskAction::VerifyBankInstrumentCoverage { .. }
            )
        }) && let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::Reconcile,
            "declaring a bank reconciliation close checkpoint",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self.prepare_close_history(cx, capability, true).await? {
            return Ok(Err(refusal));
        }
        if definition.tasks.is_empty()
            || definition.tasks.len() > fa_model::limits::MAX_CLOSE_RUN_TASKS
        {
            return Ok(Err(crate::draft_review::invalid(format!(
                "a close graph needs 1..={} tasks (max_close_run_tasks={}); received {}",
                fa_model::limits::MAX_CLOSE_RUN_TASKS,
                fa_model::limits::MAX_CLOSE_RUN_TASKS,
                definition.tasks.len(),
            ))));
        }
        let ordinals = definition
            .tasks
            .iter()
            .filter_map(|task| match task.action {
                fa_journal::CloseTaskAction::RequireCurrentStatementIssuance { ordinal } => {
                    Some(ordinal)
                }
                _ => None,
            });
        if let Err(refusal) = self
            .verify_close_open_issuances(
                cx,
                capability,
                &definition.name,
                &definition.period,
                ordinals,
            )
            .await?
        {
            return Ok(Err(refusal));
        }
        for task in &definition.tasks {
            if let fa_journal::CloseTaskAction::PostRecurring {
                source_known_at,
                expected_entries,
            } = &task.action
            {
                let rehearsal = match self
                    .rehearse_recurring_close(cx, capability, &definition.period, *source_known_at)
                    .await?
                {
                    Ok(rehearsal) => rehearsal,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                if rehearsal.entries != *expected_entries {
                    return Ok(Err(crate::draft_review::invalid(
                        "the recurring task effects do not match the retained source replay",
                    )));
                }
            }
            if let fa_journal::CloseTaskAction::PromoteDraft {
                source,
                certificate_digest,
                expected_entries,
            } = &task.action
            {
                let (verified_source, verified_entries) = match self
                    .replay_close_draft(cx, capability, certificate_digest, &definition.period)
                    .await?
                {
                    Ok(reviewed) => reviewed,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                if source != &verified_source || expected_entries != &verified_entries {
                    return Ok(Err(crate::draft_review::invalid(
                        "the close task source or effects do not match its fully replayed retained certificate",
                    )));
                }
            }
        }
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::close_run::create_close_run(
            &mut self.db,
            cx,
            &self.context,
            definition,
            capability,
            description,
        )
        .await?)
    }

    /// Read durable completion and dependency readiness under current
    /// whole-book authority, including after reopening the book.
    pub async fn close_run_status(
        &mut self,
        cx: &PurposeContexts,
        name: &str,
        capability: &fa_journal::Capability,
    ) -> Outcome<Option<fa_journal::close_run::CloseRunView>> {
        if let Err(refusal) = self.prepare_close_history(cx, capability, false).await? {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::close_run::close_run_status(
                db, cx, book, name, capability,
            )?)
        })
    }

    pub(crate) async fn verify_close_run_checkpoints(
        &mut self,
        cx: &PurposeContexts,
        name: &str,
        capability: &fa_journal::Capability,
        replay_at: Option<CommitSeq>,
    ) -> Outcome<()> {
        if let Err(refusal) =
            self.admit_close_run_bank_sources(cx, name, None, replay_at, capability)?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.prepare_close_history(cx, capability, false).await? {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::close_run::verify_close_run_checkpoints(
                db, cx, book, name, capability, replay_at,
            )?)
        })
    }

    /// Authenticate a current native issuance and fully replay its retained
    /// statement. Certificate identity alone never supplies the facade's
    /// accounting verdict. This method publishes nothing.
    pub async fn verify_statement_issuance_checkpoint(
        &mut self,
        cx: &PurposeContexts,
        period: &str,
        ordinal: u32,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::StatementIssuanceCheckpoint> {
        Ok(self
            .replay_statement_issuance_checkpoint(cx, period, ordinal, known_at, capability)
            .await?
            .map(|member| member.checkpoint))
    }

    pub(crate) async fn replay_statement_issuance_checkpoint(
        &mut self,
        cx: &PurposeContexts,
        period: &str,
        ordinal: u32,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::CompletedCloseStatement> {
        if let Err(refusal) = self
            .prepare_close_history_at(cx, capability, false, known_at)
            .await?
        {
            return Ok(Err(refusal));
        }
        let checkpoint = match self.query(cx, |db, book| {
            Ok(fa_journal::close_run::verify_statement_issuance_checkpoint(
                db, cx, book, capability, period, ordinal, known_at,
            )?)
        })? {
            Ok(checkpoint) => checkpoint,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let issuance = &checkpoint.issuance().issuance;
        let artifact = match crate::certificate_store::read_artifact_at(
            &self.db,
            &cx.query(),
            &self.context,
            &self.blobs,
            &issuance.certificate,
            checkpoint.known_at(),
        )
        .await?
        {
            Ok(artifact) => artifact,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Some(source) = artifact.as_native() {
            if source.book_id != self.context.book_id || source.branch_id != fa_model::Id128::TRUNK
            {
                return Ok(Err(fa_journal::issuance::not_issuable(
                    "the close prerequisite is not this book's retained trunk statement",
                )));
            }
            let Some(metadata) = source
                .selection
                .statement_metadata()
                .map_err(KernelError::from)?
            else {
                return Ok(Err(fa_journal::issuance::not_issuable(
                    "the close prerequisite is not a statement",
                )));
            };
            if !metadata.periods.iter().any(|selected| selected == period)
                || metadata.definition_digest != issuance.definition_digest
                || metadata.definition_name != issuance.definition_name
                || metadata.definition_version != issuance.definition_version
                || source.known_at != issuance.certified_at
            {
                return Ok(Err(fa_journal::issuance::not_issuable(
                    "the retained statement differs from its native issuance",
                )));
            }
            return Ok(self.replay_report(cx, source)?.map(|report| {
                crate::CompletedCloseStatement {
                    checkpoint,
                    selection: Some(source.selection.clone()),
                    report: crate::CompletedCloseReport::Native(report),
                    time_selection: source.time_selection.clone(),
                    output_digest: source.output_digest,
                }
            }));
        }
        let bytes = match artifact.canonical_bytes() {
            Ok(bytes) => bytes,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let binding = match fa_journal::close_run::parse_supplementary_statement_certificate(&bytes)
        {
            Ok(Some(binding)) => binding,
            Ok(None) => {
                return Ok(Err(fa_journal::issuance::not_issuable(
                    "the close prerequisite is not an issuable statement family",
                )));
            }
            Err(refusal) => return Ok(Err(refusal)),
        };
        if binding.digest != issuance.certificate
            || binding.book_id != self.context.book_id
            || binding.branch_id != fa_model::Id128::TRUNK
            || binding.certified_at != issuance.certified_at
            || binding.definition_digest != issuance.definition_digest
            || binding.definition_name != issuance.definition_name
            || binding.definition_version != issuance.definition_version
        {
            return Ok(Err(fa_journal::issuance::not_issuable(
                "the retained supplementary statement differs from its native issuance",
            )));
        }
        let Some(period_row) = self.query(cx, |db, book| {
            Ok(fa_journal::period_creation::canonical_period_at(
                db,
                book,
                period,
                issuance.certified_at,
            )?)
        })?
        else {
            return Ok(Err(fa_journal::issuance::not_issuable(
                "the issued period does not exist at the statement's certified prefix",
            )));
        };
        if !match fa_journal::close_run::supplementary_period_matches(
            &self.context,
            &period_row,
            &binding,
        ) {
            Ok(matched) => matched,
            Err(refusal) => return Ok(Err(refusal)),
        } {
            return Ok(Err(fa_journal::issuance::not_issuable(
                "the retained supplementary statement does not match the issued period",
            )));
        }
        let principal = capability.holder();
        if let Err(refusal) = self
            .prepare_report_history(cx, principal, capability, Some(issuance.certified_at))
            .await?
        {
            return Ok(Err(refusal));
        }
        let output_digest = artifact.output_digest();
        let report = if let Some(cert) = artifact.as_cash_flow() {
            match self.replay_cash_flow(
                cx,
                principal,
                capability,
                cert,
                cert.request(),
                cert.definition(),
            )? {
                Ok(report) => crate::CompletedCloseReport::CashFlow(Box::new(report)),
                Err(refusal) => return Ok(Err(refusal)),
            }
        } else if let Some(cert) = artifact.as_policy_cash_flow() {
            match self.replay_cash_flow_with_policy(
                cx,
                principal,
                capability,
                cert,
                cert.request(),
                cert.policy(),
            )? {
                Ok(report) => crate::CompletedCloseReport::PolicyCashFlow(Box::new(report)),
                Err(refusal) => return Ok(Err(refusal)),
            }
        } else if let Some(cert) = artifact.as_split_cash_flow() {
            match self.replay_split_cash_flow(
                cx,
                principal,
                capability,
                cert,
                cert.request(),
                cert.definition(),
            )? {
                Ok(report) => crate::CompletedCloseReport::SplitCashFlow(Box::new(report)),
                Err(refusal) => return Ok(Err(refusal)),
            }
        } else if let Some(cert) = artifact.as_indirect_cash_flow() {
            let request = crate::IndirectCashFlowRequest {
                cash: cert.source_certificate().request().clone(),
                cash_definition: cert.source_certificate().definition(),
                income_periods: cert.income_periods().to_vec(),
                definition: cert.definition().clone(),
            };
            match self.replay_indirect_cash_flow(cx, principal, capability, cert, &request)? {
                Ok(report) => crate::CompletedCloseReport::IndirectCashFlow(Box::new(report)),
                Err(refusal) => return Ok(Err(refusal)),
            }
        } else if let Some(cert) = artifact.as_equity_roll_forward() {
            match self.replay_equity_roll_forward(
                cx,
                principal,
                capability,
                cert,
                cert.request(),
            )? {
                Ok(report) => crate::CompletedCloseReport::EquityRollForward {
                    report: Box::new(report),
                    legacy: cert.is_legacy(),
                },
                Err(refusal) => return Ok(Err(refusal)),
            }
        } else {
            return Ok(Err(fa_journal::issuance::not_issuable(
                "the close prerequisite is not an issuable statement family",
            )));
        };
        Ok(Ok(crate::CompletedCloseStatement {
            checkpoint,
            selection: None,
            report,
            time_selection: None,
            output_digest,
        }))
    }

    pub(crate) async fn statement_issuance_basis_at(
        &mut self,
        cx: &PurposeContexts,
        period: &str,
        ordinal: u32,
        at: CommitSeq,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::StatementIssuanceCheckpoint> {
        if let Err(refusal) = self
            .prepare_close_history_at(cx, capability, false, Some(at))
            .await?
        {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            Ok(fa_journal::close_run::statement_issuance_source_checkpoint(
                db, cx, book, capability, period, ordinal, at,
            )?)
        })
    }

    /// Authenticate a retained bank reconciliation at the selected prefix.
    /// Current whole-book Read and Reconcile precede history hydration. The
    /// statement must end with the close period and its cash and match claims
    /// must still hold; this read does not create or refresh an attestation.
    pub async fn verify_bank_reconciliation_checkpoint(
        &mut self,
        cx: &PurposeContexts,
        manifest_oid: fa_model::Oid,
        period: &str,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::BankReconciliationCheckpoint> {
        if let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::Reconcile,
            "verifying a bank reconciliation close checkpoint",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self
            .prepare_close_history_at(cx, capability, false, known_at)
            .await?
        {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            Ok(
                fa_journal::close_run::verify_bank_reconciliation_checkpoint(
                    db,
                    cx,
                    book,
                    capability,
                    manifest_oid,
                    period,
                    known_at,
                )?,
            )
        })
    }

    /// Authenticate complete registered-bank coverage at one recorded prefix.
    /// Current whole-book Read and Reconcile precede source hydration, even
    /// when the explicitly selected manifest list or native inventory is empty.
    pub async fn verify_bank_instrument_coverage_checkpoint(
        &mut self,
        cx: &PurposeContexts,
        manifest_oids: &[fa_model::Oid],
        period: &str,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::BankInstrumentCoverageCheckpoint> {
        if let Err(denial) = fa_policy::require(
            capability,
            fa_policy::Op::Reconcile,
            "verifying complete registered-bank close coverage",
        ) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let Err(refusal) = self
            .prepare_close_history_at(cx, capability, false, known_at)
            .await?
        {
            return Ok(Err(refusal));
        }
        self.query(cx, |db, book| {
            Ok(
                fa_journal::close_run::verify_bank_instrument_coverage_checkpoint(
                    db,
                    cx,
                    book,
                    capability,
                    manifest_oids,
                    period,
                    known_at,
                )?,
            )
        })
    }

    /// Discover the one-to-one period-end manifest set from retained bank
    /// reconciliation history at the admitted recorded prefix.
    pub async fn discover_bank_instrument_coverage(
        &mut self,
        cx: &PurposeContexts,
        period: &str,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::close_run::BankInstrumentCoverageCheckpoint> {
        Ok(fa_journal::close_run::discover_bank_instrument_coverage(
            &mut self.db,
            cx,
            &self.context,
            capability,
            period,
            known_at,
        )
        .await?)
    }

    /// Prepare a ready period task's native proposal for independent review.
    #[allow(clippy::too_many_arguments)]
    pub async fn plan_close_task_transition(
        &mut self,
        cx: &PurposeContexts,
        name: &str,
        task: &str,
        capability: &fa_journal::Capability,
        reason_code: u16,
        key: &[u8],
        description: &str,
    ) -> Outcome<fa_journal::TransitionPlan> {
        if let Err(refusal) = self.query(cx, |db, book| {
            Ok(fa_journal::close_run::admit_close_task_transition_plan(
                db, book, capability, name, task,
            )?)
        })? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.prepare_close_history(cx, capability, false).await? {
            return Ok(Err(refusal));
        }
        let description = self.seal_text(cx, description)?;
        self.query(cx, |db, book| {
            Ok(fa_journal::close_run::plan_close_task_transition(
                db,
                cx,
                book,
                name,
                task,
                capability,
                reason_code,
                key,
                description,
            )?)
        })
    }

    /// Execute one ready task and atomically journal its completion receipt.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_close_task(
        &mut self,
        cx: &PurposeContexts,
        name: &str,
        task: &str,
        capability: fa_journal::Capability,
        description: &str,
        transition_plan: Option<fa_journal::TransitionPlan>,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<fa_journal::close_run::CloseTaskRecorded> {
        self.execute_close_task_with_review(
            cx,
            name,
            task,
            capability,
            description,
            transition_plan,
            approvals,
            None,
        )
        .await
    }

    /// The sync facade has replayed this selected combined review. The native
    /// boundary rechecks its identity/frontier and binds it to the task effect.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_close_task_with_review(
        &mut self,
        cx: &PurposeContexts,
        name: &str,
        task: &str,
        capability: fa_journal::Capability,
        description: &str,
        transition_plan: Option<fa_journal::TransitionPlan>,
        approvals: Vec<fa_model::ApprovalRef>,
        review: Option<fa_journal::close_run::CloseTaskReview>,
    ) -> Outcome<fa_journal::close_run::CloseTaskRecorded> {
        if let Err(refusal) =
            self.admit_close_run_bank_sources(cx, name, Some(task), None, &capability)?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.prepare_close_history(cx, &capability, true).await? {
            return Ok(Err(refusal));
        }
        let view = match self.close_run_status(cx, name, &capability).await? {
            Ok(view) => view,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Some(view) = view {
            let pending = view
                .tasks
                .iter()
                .find(|state| state.id == task)
                .is_some_and(|state| state.completion.is_none());
            let terminal = view
                .body
                .tasks
                .iter()
                .find(|body| body.id == task)
                .is_some_and(|body| {
                    matches!(
                        body.action,
                        fa_model::CloseTaskBodyAction::PeriodTransition { .. }
                    )
                });
            if pending {
                for body in &view.body.tasks {
                    if let fa_model::CloseTaskBodyAction::RequireCurrentStatementIssuance {
                        ordinal,
                    } = body.action
                        && (body.id == task || terminal)
                        && let Err(refusal) = self
                            .verify_statement_issuance_checkpoint(
                                cx,
                                &view.body.period,
                                ordinal,
                                None,
                                &capability,
                            )
                            .await?
                    {
                        return Ok(Err(refusal));
                    }
                }
            }
        }
        let description = self.seal_text(cx, description)?;
        Ok(fa_journal::close_run::execute_close_task(
            &mut self.db,
            cx,
            &self.context,
            name,
            task,
            fa_journal::close_run::CloseTaskRequest {
                capability,
                description,
                transition_plan,
                approvals,
                review,
            },
        )
        .await?)
    }
}
