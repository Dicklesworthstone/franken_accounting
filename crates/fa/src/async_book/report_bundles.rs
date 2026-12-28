use asupersync::fs::Vfs;
use fa_journal::KernelError;
use fa_model::EntryClass;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::{AsyncBook, bundle_basis_at};
use crate::book::{BookError, Outcome, ProducedBundle};

/// Borrow the exact certificate being exported while sharing its native
/// source closure. A composed report always keeps its outer bytes and digest.
#[derive(Clone, Copy)]
enum ReportBundleCertificate<'a> {
    Native(&'a crate::ReportCertificate),
    Summary(&'a crate::SummaryCertificate),
    StatementDiff(&'a crate::StatementDiffCertificate),
    StatementTrace(&'a crate::StatementTraceCertificate),
    Aging(&'a crate::AgingCertificate),
    Lots(&'a crate::LotsCertificate),
    Procedure(&'a crate::ProcedureCertificate),
    DueDateAging(&'a crate::DueDateAgingCertificate),
    RollForward(&'a crate::RollForwardCertificate),
    EquityRollForward(&'a crate::EquityRollForwardCertificate),
    EquityRollForwardDiff {
        certificate: &'a crate::EquityRollForwardDiffCertificate,
        expected: &'a crate::EquityRollForwardDiffRequest,
    },
    CashFlow(&'a crate::CashFlowCertificate),
    CashFlowPolicy(&'a crate::cash_flow_policy::CashFlowPolicyCertificate),
    SplitCashFlow {
        certificate: &'a crate::cash_flow_split::CashFlowSplitCertificate,
        expected: &'a crate::RollForwardRequest,
        expected_definition: &'a crate::cash_flow_split::CashFlowSplitDefinition,
    },
    IndirectCashFlow {
        certificate: &'a crate::IndirectCashFlowCertificate,
        expected: &'a crate::IndirectCashFlowRequest,
    },
    AgingReconciliation {
        certificate: &'a crate::AgingReconciliationCertificate,
        expected: &'a crate::AgingReconciliationRequest,
    },
    AgingPortfolio {
        certificate: &'a crate::aging::portfolio::AgingPortfolioCertificate,
        expected: &'a crate::aging::portfolio::AgingPortfolioRequest,
    },
    DueDateAgingReconciliation {
        certificate: &'a crate::DueDateAgingReconciliationCertificate,
        expected: &'a crate::AgingReconciliationRequest,
    },
    NativeSubledger {
        certificate: &'a crate::NativeSubledgerCertificate,
        expected: &'a crate::NativeSubledgerRequest,
    },
    ExternalFeed {
        certificate: &'a crate::ExternalFeedCertificate,
        expected: &'a crate::ExternalFeedRequest,
    },
}

impl<'a> ReportBundleCertificate<'a> {
    fn source(self) -> &'a crate::ReportCertificate {
        match self {
            Self::Native(certificate) => certificate,
            Self::Summary(certificate) => certificate.source_certificate(),
            Self::StatementDiff(certificate) => certificate.sources().1,
            Self::StatementTrace(certificate) => {
                &certificate.sources()[certificate.sources().len() - 1]
            }
            Self::Aging(certificate) => certificate.source(),
            Self::Lots(certificate) => certificate.source(),
            Self::Procedure(certificate) => certificate.source_certificate(),
            Self::DueDateAging(certificate) => certificate.source(),
            Self::RollForward(certificate) => certificate.source_certificate(),
            Self::EquityRollForward(certificate) => {
                certificate.source_certificate().source_certificate()
            }
            Self::EquityRollForwardDiff { certificate, .. } => certificate
                .sources()
                .1
                .source_certificate()
                .source_certificate(),
            Self::CashFlow(certificate) => certificate.source_certificate().source_certificate(),
            Self::CashFlowPolicy(certificate) => certificate
                .source_certificate()
                .source_certificate()
                .source_certificate(),
            Self::SplitCashFlow { certificate, .. } => {
                certificate.source_certificate().source_certificate()
            }
            Self::IndirectCashFlow { certificate, .. } => {
                certificate.source_certificate().native_source_certificate()
            }
            Self::AgingReconciliation { certificate, .. } => certificate.aging_source().source(),
            Self::AgingPortfolio { certificate, .. } => certificate.aging_source().source(),
            Self::DueDateAgingReconciliation { certificate, .. } => {
                certificate.aging_source().source()
            }
            Self::NativeSubledger { certificate, .. } => certificate.source_certificate(),
            Self::ExternalFeed { certificate, .. } => certificate.source_certificate(),
        }
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Export a native or dimension-filtered trial balance, statement, open-item
    /// or balance-explanation certificate with a signed, payload-complete journal prefix. The complete
    /// prefix is disclosed, so account/effective scope caveats cannot be served
    /// by filtering its records. The certificate is replayed before production.
    pub async fn produce_report_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::Native(certificate),
        )
        .await
    }

    /// Export a summary trial balance with its complete native source and
    /// historical chart. The outer certificate binds roots, membership,
    /// uncovered leaves and exact output. Independent verification requires
    /// the original four-registry closure and a complete signed prefix.
    pub async fn produce_summary_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::SummaryCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::Summary(certificate),
        )
        .await
    }

    /// Export an effective-date aging schedule and its native OpenItems source
    /// over one signed complete prefix. The outer certificate binds the cutoff,
    /// bucket boundaries and exact historical output; it is never replaced by
    /// the all-effective-time source certificate. Current whole-book read and
    /// produce authority are required before either history is observed.
    pub async fn produce_aging_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::AgingCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::Aging(certificate),
        )
        .await
    }

    /// Export an authenticated native-cost lot schedule and relief lineage.
    /// Offline recipients must independently supply the expected base unit.
    /// The complete source prefix proves the selected account schedule, not
    /// FIFO/LIFO selection, tax treatment or disposal admission.
    pub async fn produce_lots_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::LotsCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::Lots(certificate),
        )
        .await
    }

    /// Export a jet.round_amounts v1 run for independent replay from a signed
    /// complete journal prefix. The native source, exact procedure output,
    /// canonical procedure definition and decision policy travel together.
    /// This bounded profile requires no effective cutoff or input handles;
    /// other procedure families remain available through native replay.
    pub async fn produce_procedure_report_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::ProcedureCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::Procedure(certificate),
        )
        .await
    }

    /// Export both historical native or functional statements and their complete bridge over
    /// one signed journal prefix. The original registry closure must be
    /// identical on both sides. Replay checks the two recorded frontiers before
    /// the outer certificate is packaged; no issuance or case approval follows
    /// from the comparison alone. Functional comparisons carry the original
    /// six registries, Book parameters and exact Rate closure through the later source.
    pub async fn produce_statement_diff_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::StatementDiffCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::StatementDiff(certificate),
        )
        .await
    }

    /// Export every adjacent native or functional statement publication,
    /// including zero effects, over one complete signed prefix and one registry
    /// epoch. Functional traces retain the original Book parameters, six
    /// registries and exact Rate closure through the final source; each earlier
    /// source is replayed against its own historical subset.
    pub async fn produce_statement_trace_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::StatementTraceCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::StatementTrace(certificate),
        )
        .await
    }

    /// Export contractual-maturity aging over the complete signed prefix.
    /// The outer certificate binds the basis, cutoff, installment relief and
    /// unscheduled items; extension 33 is retained inside its original entries.
    pub async fn produce_due_date_aging_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::DueDateAgingCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::DueDateAging(certificate),
        )
        .await
    }

    /// Export an exact account lead schedule over one authenticated prefix.
    /// Its explicit account/unit/date selection, opening stock, every posted
    /// movement and closing stock remain bound by the outer certificate.
    /// Current whole-book read and produce precede any history observation.
    pub async fn produce_roll_forward_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::RollForwardCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::RollForward(certificate),
        )
        .await
    }

    /// Export classified direct cash flow with its exact original movements,
    /// opening and closing stock, and authenticated historical registry inputs.
    /// The outer certificate binds the complete explicit classification; its
    /// roll-forward source alone cannot authenticate those professional inputs.
    pub async fn produce_cash_flow_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::CashFlowCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::CashFlow(certificate),
        )
        .await
    }

    /// Export the complete Statement of Changes in Equity over its historical
    /// equity/income chart and native lead schedule. The original outer
    /// certificate binds owner role choices as well as every movement and total.
    pub async fn produce_equity_roll_forward_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::EquityRollForwardCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::EquityRollForward(certificate),
        )
        .await
    }

    /// Export both original v2 equity certificates, their complete provenance
    /// and the exact comparison after replay against an independent question.
    #[allow(clippy::too_many_arguments)]
    pub async fn produce_equity_roll_forward_diff_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::EquityRollForwardDiffCertificate,
        expected: &crate::EquityRollForwardDiffRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::EquityRollForwardDiff {
                certificate,
                expected,
            },
        )
        .await
    }

    /// Export policy-classified direct cash flow. Replay derives each decision
    /// from the original complete counterpart entries before the exact policy,
    /// including unused rules and explicit overrides, is signed in the bundle.
    /// This does not journal, activate or approve the caller's policy.
    pub async fn produce_cash_flow_policy_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::cash_flow_policy::CashFlowPolicyCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::CashFlowPolicy(certificate),
        )
        .await
    }

    /// Export exact portions of original cash legs over one signed complete
    /// prefix. The independently fixed request and full split definition are
    /// replayed before export; equal section totals do not substitute for the
    /// recipient's classifications, original citations or reasons.
    #[allow(clippy::too_many_arguments)]
    pub async fn produce_split_cash_flow_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::cash_flow_split::CashFlowSplitCertificate,
        expected: &crate::RollForwardRequest,
        expected_definition: &crate::cash_flow_split::CashFlowSplitDefinition,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::SplitCashFlow {
                certificate,
                expected,
                expected_definition,
            },
        )
        .await
    }

    /// Export an indirect earnings-to-cash workpaper over its original signed
    /// whole-book prefix. Native replay validates the independently selected
    /// cash basis, income periods, adjustment citations and exact output before
    /// any bundle is assembled. Classification judgments remain report inputs.
    pub async fn produce_indirect_cash_flow_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::IndirectCashFlowCertificate,
        expected: &crate::IndirectCashFlowRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::IndirectCashFlow {
                certificate,
                expected,
            },
        )
        .await
    }

    /// Export the original aging/control reconciliation and both native
    /// sources over one signed complete prefix. The recipient must independently
    /// select the account, cutoff, fixed sequence and age bands in `expected`.
    /// Both sources are replayed before export; current whole-book read and
    /// produce authority are required before observing retained history.
    pub async fn produce_aging_reconciliation_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::AgingReconciliationCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::AgingReconciliation {
                certificate,
                expected,
            },
        )
        .await
    }

    /// Export the complete historical chart partition and all selected aging
    /// comparisons. Both native sources are replayed against the independently
    /// selected request before their original closure is disclosed.
    pub async fn produce_aging_portfolio_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::aging::portfolio::AgingPortfolioCertificate,
        expected: &crate::aging::portfolio::AgingPortfolioRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::AgingPortfolio {
                certificate,
                expected,
            },
        )
        .await
    }

    /// Export due-date/control reconciliation with both original source
    /// certificates over a complete signed journal and registry closure.
    pub async fn produce_due_date_aging_reconciliation_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::DueDateAgingReconciliationCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::DueDateAgingReconciliation {
                certificate,
                expected,
            },
        )
        .await
    }

    /// Export the complete native party-detail/control reconciliation over its
    /// original signed prefix. The recipient independently fixes the subledger
    /// code, control account, civil cutoff and recorded sequence in `expected`.
    pub async fn produce_native_subledger_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::NativeSubledgerCertificate,
        expected: &crate::NativeSubledgerRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::NativeSubledger {
                certificate,
                expected,
            },
        )
        .await
    }

    /// Export reviewed external detail and every selected control-account
    /// effect for a recipient's independently fixed feed, cutoff and prefix.
    pub async fn produce_external_feed_bundle(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        certificate: &crate::ExternalFeedCertificate,
        expected: &crate::ExternalFeedRequest,
    ) -> Outcome<Option<ProducedBundle>> {
        self.produce_report_bundle_inner(
            cx,
            principal,
            capability,
            state,
            ReportBundleCertificate::ExternalFeed {
                certificate,
                expected,
            },
        )
        .await
    }

    async fn produce_report_bundle_inner(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &fa_policy::Capability,
        state: Option<fa_model::Oid>,
        report: ReportBundleCertificate<'_>,
    ) -> Outcome<Option<ProducedBundle>> {
        let certificate = report.source();
        cx.query().checkpoint().map_err(BookError::Context)?;
        // Every bundle verifies current journal/checkpoint integrity, and
        // source replay can also read current registry state. A historical
        // certificate or checkpoint selector does not bound those reads.
        let reach = fa_policy::Reach::whole_book(true);
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context.book_id)
            .and_then(|()| {
                fa_policy::require(
                    capability,
                    fa_policy::Op::Produce,
                    "producing a certified report bundle",
                )
            })
            .and_then(|()| fa_policy::reach(capability, &reach, None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        if let ReportBundleCertificate::Procedure(procedure) = report
            && let Err(refusal) = procedure.check_offline_profile()
        {
            return Ok(Err(refusal));
        }
        if let ReportBundleCertificate::ExternalFeed { certificate, .. } = report
            && let Err(refusal) = certificate.check_offline_profile()
        {
            return Ok(Err(refusal));
        }
        let consolidation = matches!(
            &certificate.selection,
            crate::ReportSelection::Consolidation { .. }
                | crate::ReportSelection::FunctionalConsolidation { .. }
                | crate::ReportSelection::DeclaredConsolidation { .. }
                | crate::ReportSelection::DeclaredFunctionalConsolidation { .. }
                | crate::ReportSelection::DeclaredConsolidationRange(_)
                | crate::ReportSelection::DeclaredFunctionalConsolidationRange(_)
        );
        if certificate.book_id != self.context.book_id
            || !matches!(
                &certificate.selection,
                crate::ReportSelection::TrialBalance(_)
                    | crate::ReportSelection::FunctionalTrialBalance(_)
                    | crate::ReportSelection::FunctionalDimensionTrialBalance { .. }
                    | crate::ReportSelection::FunctionalStatement(_)
                    | crate::ReportSelection::Consolidation { .. }
                    | crate::ReportSelection::FunctionalConsolidation { .. }
                    | crate::ReportSelection::DeclaredConsolidation { .. }
                    | crate::ReportSelection::DeclaredFunctionalConsolidation { .. }
                    | crate::ReportSelection::DeclaredConsolidationRange(_)
                    | crate::ReportSelection::DeclaredFunctionalConsolidationRange(_)
                    | crate::ReportSelection::DimensionTrialBalance { .. }
                    | crate::ReportSelection::Statement(_)
                    | crate::ReportSelection::CustomStatement(_)
                    | crate::ReportSelection::RegulatorySchedule(_)
                    | crate::ReportSelection::OpenItems { .. }
                    | crate::ReportSelection::ExplainBalance { .. }
            )
        {
            return Ok(Err(fa_journal::Refusal::new(
                fa_notary::code::SCOPE_UNSUPPORTED,
                fa_journal::exit::REFUSAL,
                "offline report production requires this book's native or functional trial-balance, built-in, custom or regulatory statement, one-book consolidation, dimension-filtered trial-balance, open-item or balance-explanation certificate",
                "plan §13.1–13.3 (complete authenticated report inputs)",
                "certify fa tb (optionally --functional or --dimension kind=value), fa statement (optionally --functional), fa consolidate (optionally --functional), fa open-items or fa explain balance report, then produce its C:<oid> against a checkpoint covering its sequence and any retained time frontier",
            )));
        }
        if let crate::ReportSelection::DimensionTrialBalance {
            dimension, value, ..
        } = &certificate.selection
            && dimension == fa_model::LEGAL_ENTITY_DIMENSION_CODE
        {
            return Ok(Err(fa_journal::Refusal::new(
                fa_notary::code::SCOPE_UNSUPPORTED,
                fa_journal::exit::REFUSAL,
                "a company's native trial balance has no portable profile: the verifier rebuilds the companies from the Book parameters, which only the functional report bundle carries",
                "plan §13.3, bead fa-ci14 (an offline company selection is checked against the certificate-bound Book parameters)",
                format!(
                    "run fa tb --functional --dimension legal_entity={value} --certify with this certificate's --period or --as-of, and produce that C:<oid>; fa replay reproduces the native certificate in the book"
                ),
            )));
        }
        if (consolidation
            || matches!(
                &certificate.selection,
                crate::ReportSelection::FunctionalTrialBalance(_)
                    | crate::ReportSelection::FunctionalDimensionTrialBalance { .. }
                    | crate::ReportSelection::FunctionalStatement(_)
                    | crate::ReportSelection::CustomStatement(_)
                    | crate::ReportSelection::RegulatorySchedule(_)
            ))
            && (certificate.branch_id != fa_model::Id128::TRUNK
                || (certificate.time_selection.is_some()
                    && matches!(
                        &certificate.selection,
                        crate::ReportSelection::CustomStatement(_)
                            | crate::ReportSelection::RegulatorySchedule(_)
                    )))
        {
            return Ok(Err(fa_journal::Refusal::new(
                fa_notary::code::SCOPE_UNSUPPORTED,
                fa_journal::exit::REFUSAL,
                "portable functional and group reports require trunk; custom and regulatory statements also require a recorded-sequence selector",
                "plan §5.3 / §13.3 (the independent valuation profile has explicit source coordinates)",
                "certify fa tb --functional, fa statement --functional or fa consolidate on trunk; use a fixed recorded sequence for custom or regulatory statements",
            )));
        }
        // A statement comparison or trace may cross a unit registration: the
        // bundle then carries each earlier source's units document (fa-caud).
        let history_start = if let ReportBundleCertificate::StatementTrace(trace) = report {
            trace.sources()[0].known_at
        } else if let ReportBundleCertificate::EquityRollForwardDiff { certificate, .. } = report {
            let (before, after) = certificate.sources();
            let before = before.source_certificate().source_certificate();
            let after = after.source_certificate().source_certificate();
            if before.registry_digest != after.registry_digest {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_notary::code::SCOPE_UNSUPPORTED,
                    fa_journal::exit::REFUSAL,
                    "portable equity comparisons require the same original registry closure on both sources",
                    "plan §8.3 / §12.1 / §13.3 (independent reconstruction of both original equity reports)",
                    "export an equity comparison within one retained registry epoch; replay cross-epoch comparisons in the original book",
                )));
            }
            before.known_at
        } else if let ReportBundleCertificate::StatementDiff(comparison) = report {
            comparison.sources().0.known_at
        } else {
            certificate.known_at
        };
        // Functional replay verifies immutable Entry births and original
        // carrying/Rate evidence even when a source selects HEAD. A cold
        // checkpoint can answer today's rows without having that history
        // loaded; the ordinary report preparation intentionally skips it.
        let prepared = if matches!(report, ReportBundleCertificate::ExternalFeed { .. }) {
            self.prepare_external_feed_history(cx, principal, capability, Some(history_start))
                .await?
        } else if certificate.selection.uses_functional_valuations() {
            self.prepare_functional_report(
                cx,
                principal,
                capability,
                Some(certificate.known_at),
                true,
            )
            .await?
            .map(|_| ())
        } else {
            self.prepare_report_history(cx, principal, capability, Some(history_start))
                .await?
        };
        if let Err(refusal) = prepared {
            return Ok(Err(refusal));
        }
        let replayed = match report {
            ReportBundleCertificate::Summary(certificate) => {
                if let Err(refusal) =
                    self.replay_summary_trial_balance(cx, principal, capability, certificate)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::StatementDiff(comparison) => {
                if let Err(refusal) =
                    self.replay_statement_diff(cx, principal, capability, comparison)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::StatementTrace(trace) => {
                if let Err(refusal) =
                    self.replay_statement_trace(cx, principal, capability, trace)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::Native(certificate) => {
                match self.replay_report(cx, certificate)? {
                    Ok(report) => Some(report),
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::Aging(certificate) => {
                if let Err(refusal) =
                    self.replay_effective_date_aging(cx, principal, capability, certificate)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::Lots(certificate) => {
                if let Err(refusal) = self.replay_lots(cx, principal, capability, certificate)? {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::Procedure(certificate) => {
                if let Err(refusal) =
                    self.replay_procedure(cx, principal, capability, certificate)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::DueDateAging(certificate) => {
                if let Err(refusal) =
                    self.replay_due_date_aging(cx, principal, capability, certificate)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::RollForward(certificate) => {
                if let Err(refusal) =
                    self.replay_roll_forward(cx, principal, capability, certificate)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::EquityRollForward(certificate) => {
                if let Err(refusal) = self.replay_equity_roll_forward(
                    cx,
                    principal,
                    capability,
                    certificate,
                    certificate.request(),
                )? {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::EquityRollForwardDiff {
                certificate,
                expected,
            } => {
                if let Err(refusal) = self.replay_equity_roll_forward_diff(
                    cx,
                    principal,
                    capability,
                    certificate,
                    expected,
                )? {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::CashFlow(certificate) => {
                if let Err(refusal) = self.replay_cash_flow(
                    cx,
                    principal,
                    capability,
                    certificate,
                    certificate.request(),
                    certificate.definition(),
                )? {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::CashFlowPolicy(certificate) => {
                if let Err(refusal) = self.replay_cash_flow_with_policy(
                    cx,
                    principal,
                    capability,
                    certificate,
                    certificate.request(),
                    certificate.policy(),
                )? {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::SplitCashFlow {
                certificate,
                expected,
                expected_definition,
            } => {
                if let Err(refusal) = self.replay_split_cash_flow(
                    cx,
                    principal,
                    capability,
                    certificate,
                    expected,
                    expected_definition,
                )? {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::IndirectCashFlow {
                certificate,
                expected,
            } => {
                if let Err(refusal) = self.replay_indirect_cash_flow(
                    cx,
                    principal,
                    capability,
                    certificate,
                    expected,
                )? {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::AgingReconciliation {
                certificate: reconciliation,
                expected,
            } => {
                if let Err(refusal) = self.replay_effective_date_aging_reconciliation(
                    cx,
                    principal,
                    capability,
                    reconciliation,
                    expected,
                )? {
                    return Ok(Err(refusal));
                }
                if reconciliation.control_source().registry_digest != certificate.registry_digest {
                    return Ok(Err(fa_journal::Refusal::new(
                        fa_notary::code::SCOPE_UNSUPPORTED,
                        fa_journal::exit::REFUSAL,
                        "portable aging/control reconciliation requires one original registry closure for both sources",
                        "plan §5.7 / §13.3 (independent reconstruction from the authenticated inputs)",
                        "retain and export aging and AsOf control sources certified against the same historical registry epoch",
                    )));
                }
                None
            }
            ReportBundleCertificate::DueDateAgingReconciliation {
                certificate: reconciliation,
                expected,
            } => {
                if let Err(refusal) = self.replay_due_date_aging_reconciliation(
                    cx,
                    principal,
                    capability,
                    reconciliation,
                    expected,
                )? {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::AgingPortfolio {
                certificate: portfolio,
                expected,
            } => {
                if let Err(refusal) =
                    self.replay_aging_portfolio(cx, principal, capability, portfolio, expected)?
                {
                    return Ok(Err(refusal));
                }
                if portfolio.control_source().registry_digest != certificate.registry_digest {
                    return Ok(Err(fa_journal::Refusal::new(
                        fa_notary::code::SCOPE_UNSUPPORTED,
                        fa_journal::exit::REFUSAL,
                        "portable aging portfolios require one original registry closure for both sources",
                        "plan §5.7 / §13.3 (independent chart coverage and native-unit comparisons)",
                        "retain and export whole-book aging and AsOf control sources certified against the same historical registry epoch",
                    )));
                }
                None
            }
            ReportBundleCertificate::NativeSubledger {
                certificate,
                expected,
            } => {
                if let Err(refusal) =
                    self.replay_native_subledger(cx, principal, capability, certificate, expected)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
            ReportBundleCertificate::ExternalFeed {
                certificate,
                expected,
            } => {
                if let Err(refusal) =
                    self.replay_external_feed(cx, principal, capability, certificate, expected)?
                {
                    return Ok(Err(refusal));
                }
                None
            }
        };
        let closure_frontier = certificate
            .time_selection
            .as_ref()
            .map_or(certificate.known_at, |time| {
                CommitSeq(time.resolution.frontier)
            });
        if certificate.time_selection.is_some()
            && self.query(cx, |db, _| {
                Ok(
                    fa_journal::genesis::read_book_spec_at(db, closure_frontier)?
                        .is_some_and(|spec| spec.opening_date.is_some()),
                )
            })?
        {
            return Ok(Err(fa_journal::Refusal::new(
                fa_notary::code::SCOPE_UNSUPPORTED,
                fa_journal::exit::REFUSAL,
                "instant report bundles cannot yet authenticate the book's opening-date admission policy",
                "plan §7.1a, §13.3 (book-genesis policy is outside the checkpoint's record prefix)",
                "certify the report at its resolved recorded sequence before producing an offline report bundle",
            )));
        }
        let requires_registry_closure = matches!(
            report,
            ReportBundleCertificate::Summary(_)
                | ReportBundleCertificate::Procedure(_)
                | ReportBundleCertificate::StatementDiff(_)
                | ReportBundleCertificate::StatementTrace(_)
                | ReportBundleCertificate::RollForward(_)
                | ReportBundleCertificate::EquityRollForward(_)
                | ReportBundleCertificate::EquityRollForwardDiff { .. }
                | ReportBundleCertificate::CashFlow(_)
                | ReportBundleCertificate::CashFlowPolicy(_)
                | ReportBundleCertificate::SplitCashFlow { .. }
                | ReportBundleCertificate::IndirectCashFlow { .. }
                | ReportBundleCertificate::AgingReconciliation { .. }
                | ReportBundleCertificate::AgingPortfolio { .. }
                | ReportBundleCertificate::DueDateAgingReconciliation { .. }
                | ReportBundleCertificate::NativeSubledger { .. }
                | ReportBundleCertificate::ExternalFeed { .. }
        ) || matches!(
            &certificate.selection,
            crate::ReportSelection::OpenItems { .. }
                | crate::ReportSelection::ExplainBalance { .. }
                | crate::ReportSelection::FunctionalTrialBalance(_)
                | crate::ReportSelection::FunctionalDimensionTrialBalance { .. }
                | crate::ReportSelection::FunctionalStatement(_)
                | crate::ReportSelection::CustomStatement(_)
                | crate::ReportSelection::RegulatorySchedule(_)
                | crate::ReportSelection::Consolidation { .. }
                | crate::ReportSelection::FunctionalConsolidation { .. }
                | crate::ReportSelection::DeclaredConsolidation { .. }
                | crate::ReportSelection::DeclaredFunctionalConsolidation { .. }
                | crate::ReportSelection::DeclaredConsolidationRange(_)
                | crate::ReportSelection::DeclaredFunctionalConsolidationRange(_)
        );
        let registries = if requires_registry_closure
            || matches!(
                &certificate.selection,
                crate::ReportSelection::Statement(_)
                    | crate::ReportSelection::DimensionTrialBalance { .. }
            ) {
            match crate::certificate::offline_report_registries_at(
                &self.db,
                &cx.query(),
                &self.context,
                certificate,
            )? {
                Ok(registries) => Some(registries),
                Err(refusal)
                    if !requires_registry_closure
                        && (refusal.code == fa_notary::code::SCOPE_UNSUPPORTED
                            || refusal.code
                                == crate::certificate::code::CERTIFICATE_REGISTRY_UNAVAILABLE) =>
                {
                    // Preserve native replay's legacy export for custom book
                    // units and supported historical closures. A v1 statement
                    // verifier must receive the complete recipient unit list;
                    // it never claims an authenticated registry universe.
                    None
                }
                Err(refusal) => return Ok(Err(refusal)),
            }
        } else {
            None
        };
        let registries = match report {
            ReportBundleCertificate::Procedure(procedure) => {
                let Some(registries) = registries else {
                    return Err(KernelError::Corrupt(
                        "procedure proof lost its native registry closure".into(),
                    )
                    .into());
                };
                match procedure.offline_registry_documents(registries) {
                    Ok(registries) => Some(registries),
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::NativeSubledger { certificate, .. } => {
                let Some(registries) = registries else {
                    return Err(KernelError::Corrupt(
                        "native-subledger proof lost its native registry closure".into(),
                    )
                    .into());
                };
                match certificate.offline_registry_documents(registries) {
                    Ok(registries) => Some(registries),
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::ExternalFeed { certificate, .. } => {
                let Some(registries) = registries else {
                    return Err(KernelError::Corrupt(
                        "external-feed proof lost its native registry closure".into(),
                    )
                    .into());
                };
                match certificate.offline_registry_documents(registries) {
                    Ok(registries) => Some(registries),
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            _ => registries,
        };
        // Each earlier source whose closure differs from the report's carries
        // its own units document, in source order (fa-caud). Units are
        // append-only, so a unit registration is the only registry change a
        // comparison or trace may cross; the verifier checks the rows.
        let earlier_sources: Vec<&crate::ReportCertificate> = match report {
            ReportBundleCertificate::StatementDiff(comparison) => vec![comparison.sources().0],
            ReportBundleCertificate::StatementTrace(trace) => trace.sources().iter().collect(),
            _ => Vec::new(),
        };
        let mut earlier_closures = Vec::new();
        let mut earlier_units = Vec::new();
        for source in earlier_sources {
            if source.registry_digest == certificate.registry_digest
                || earlier_closures.contains(&source.registry_digest)
            {
                continue;
            }
            let Some(later) = registries.as_deref() else {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_notary::code::SCOPE_UNSUPPORTED,
                    fa_journal::exit::REFUSAL,
                    "a portable statement comparison or trace across a unit registration needs the later statement's complete original registry closure",
                    "plan §12.5 / §13.3 (each source is recomputed with its own authenticated units)",
                    "retain the later statement certificate with its original registry sources before exporting it; replay the comparison in the book (fa replay)",
                )));
            };
            let earlier = match crate::certificate::offline_report_registries_at(
                &self.db,
                &cx.query(),
                &self.context,
                source,
            )? {
                Ok(earlier) => earlier,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let only_units_differ = earlier.len() == later.len()
                && earlier
                    .iter()
                    .zip(later)
                    .all(|((name, bytes), (later_name, later_bytes))| {
                        name == later_name && (name == "units" || bytes == later_bytes)
                    });
            let units = earlier.iter().find(|(name, _)| name == "units");
            let (true, Some((_, units))) = (only_units_differ, units) else {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_notary::code::SCOPE_UNSUPPORTED,
                    fa_journal::exit::REFUSAL,
                    "a portable statement comparison or trace may cross only unit registrations: another registry changed between its sources",
                    "plan §12.5 / §13.3 (each source is recomputed from its own authenticated registry closure)",
                    "export a comparison or trace whose sources all follow that registry change; replay one across it in the book (fa replay)",
                )));
            };
            earlier_closures.push(source.registry_digest);
            earlier_units.push(units.clone());
        }
        if let Some(crate::ReportOutput::ExplainBalance(explanation)) = &replayed
            && let Err(refusal) = crate::certificate::check_explanation_reasons_at(
                &self.db,
                &cx.query(),
                &self.context,
                certificate,
                explanation,
            )?
        {
            return Ok(Err(refusal));
        }
        drop(replayed);
        let at = self.head(cx)?;
        let commitment = capability
            .commitment()
            .map_err(|error| KernelError::Corrupt(format!("capability commitment: {error}")))?;
        let basis = self.query(cx, |db, book| {
            Ok(bundle_basis_at(
                db,
                cx,
                book,
                &self.signer,
                state,
                capability.known_at_pin(),
            )?)
        })?;
        let (journal, checkpoint) = match basis {
            None => return Ok(Ok(None)),
            Some(Err(refusal)) => return Ok(Err(refusal)),
            Some(Ok(basis)) => basis,
        };
        // Functional and group arithmetic use known_at, while the retained
        // time brackets may have been observed later. Their source validators
        // use the monetary prefix; the checkpoint must cover both coordinates.
        let needed = if consolidation || certificate.selection.uses_functional_valuations() {
            certificate.known_at.max(closure_frontier)
        } else {
            certificate.known_at
        };
        if journal.through_seq < needed {
            return Ok(Err(fa_journal::Refusal::new(
                fa_notary::code::SCOPE_UNSUPPORTED,
                fa_journal::exit::REFUSAL,
                format!(
                    "the checkpoint is older than the report: it covers sequence {}, and the report needs {}",
                    journal.through_seq.0, needed.0
                ),
                "plan §13.3 (complete authenticated report inputs)",
                "publish a newer checkpoint with `fa checkpoint create --grant witness`, then produce the bundle again without --state",
            )));
        }
        // The verifier names a Replacement by its signed target. One stored
        // under its caller's key, as before 2026-10-17, would be named wrongly,
        // whether it is traced or only referred to by a traced entry. The
        // verifier cannot tell how a replacement was stored, and it checks
        // references only inside the traced interval, so the producer fails
        // closed: any such replacement at or before known-at, inside the
        // interval or not, refuses the whole trace.
        if matches!(report, ReportBundleCertificate::StatementTrace(_)) {
            for leaf in journal.leaves.iter().filter(|leaf| {
                leaf.envelope.is_entry()
                    && leaf.envelope.commit_seq <= certificate.known_at
                    && leaf.envelope.class == EntryClass::REPLACEMENT
            }) {
                let fa_notary::Record::Entry(entry) = leaf.record()? else {
                    continue;
                };
                if !crate::procedure_certificate::named_by_its_target(leaf.vid, &entry.proposal) {
                    return Ok(Err(fa_journal::Refusal::new(
                        fa_notary::code::SCOPE_UNSUPPORTED,
                        fa_journal::exit::REFUSAL,
                        format!(
                            "replacement {:032x} is not stored under the identity its signed target gives it, as books before 2026-10-17 stored it under its caller's key; portable trace attribution names a replacement by its target",
                            leaf.vid.0
                        ),
                        "plan §8.3 / §13.3 (authenticate every publication and exact entry identity)",
                        "replay this trace in its original book; no partial trace is produced",
                    )));
                }
            }
        }
        if matches!(report, ReportBundleCertificate::Procedure(_))
            && let Err(refusal) = crate::procedure_certificate::check_offline_population(
                &journal,
                certificate.known_at,
            )?
        {
            return Ok(Err(refusal));
        }
        if let ReportBundleCertificate::Procedure(procedure) = report
            && let Err(refusal) = procedure.check_offline_source_profile(&journal)?
        {
            return Ok(Err(refusal));
        }
        if let ReportBundleCertificate::Procedure(procedure) = report
            && let Err(refusal) = self.check_offline_procedure_periods(cx, procedure, &journal)?
        {
            return Ok(Err(refusal));
        }
        if let crate::ReportSelection::OpenItems { account } = &certificate.selection
            && let Err(refusal) =
                fa_notary::report::check_open_items_scope(&journal, certificate.known_at, *account)?
        {
            return Ok(Err(refusal));
        }
        if matches!(
            &certificate.selection,
            crate::ReportSelection::ExplainBalance { .. }
        ) && let Err(refusal) =
            fa_notary::report::check_explanation_scope(&journal, certificate.known_at)?
        {
            return Ok(Err(refusal));
        }
        if certificate.time_selection.is_some()
            && journal.leaves.iter().any(|leaf| {
                leaf.envelope.is_entry()
                    && leaf.envelope.commit_seq <= closure_frontier
                    && matches!(
                        leaf.envelope.class,
                        EntryClass::MIGRATION | EntryClass::MIGRATION_CONTROL
                    )
            })
        {
            return Ok(Err(fa_journal::Refusal::new(
                fa_notary::code::SCOPE_UNSUPPORTED,
                fa_journal::exit::REFUSAL,
                "instant report bundles cannot yet authenticate migration-genesis admission",
                "plan §7.1a, §8.6, §13.3 (migration-genesis policy must not be inferred)",
                "certify the report at its resolved recorded sequence before producing an offline report bundle",
            )));
        }
        let book_source = if consolidation || certificate.selection.uses_functional_valuations() {
            let rate_oids = if certificate.selection.uses_functional_valuations() {
                match fa_notary::report::functional_rate_oids(&journal, certificate.known_at)? {
                    Ok(oids) => oids,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            } else {
                // Native group reports retain each unit separately; their
                // BookSpec identifies the group, not a valuation conversion.
                Vec::new()
            };
            // Stock digests bind these exact historical bytes. Re-encoding a
            // legacy BookSpec could silently change the version and digest.
            let book_spec = self.query(cx, |db, _| {
                let row = db
                    .vertex_at(fa_journal::rows::book_root(), certificate.known_at)
                    .map_err(KernelError::from)?
                    .filter(|row| row.labels.contains(&fa_model::symbols::label::BOOK))
                    .ok_or_else(|| {
                        KernelError::Corrupt("report proof has no historical Book root".into())
                    })?;
                Ok(fa_journal::rows::bytes(
                    &row,
                    fa_model::symbols::property::FA_PAYLOAD,
                    "report proof BookSpec",
                )?)
            })?;
            if !book_spec.starts_with(&2u16.to_le_bytes())
                || book_spec.len() > fa_notary::report::MAX_FUNCTIONAL_BOOK_BYTES
            {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_notary::code::SCOPE_UNSUPPORTED,
                    fa_journal::exit::REFUSAL,
                    "portable functional and consolidation reports require the canonical version-2 book basis",
                    "plan §13.3 (preserve the original historical source bytes)",
                    "replay legacy book certificates locally; do not rewrite their genesis metadata",
                )));
            }
            let query = cx.query();
            let mut rates = Vec::with_capacity(rate_oids.len());
            for oid in rate_oids {
                query.checkpoint().map_err(BookError::Context)?;
                // Use the producer's admitted reach, including its known-at
                // caveat. Redaction and current revocation are decided before
                // loading bytes; a redacted quote cannot prove exact arithmetic.
                let read = query
                    .with_restriction_async(fa_journal::read_document_for_with(
                        &mut self.db,
                        cx,
                        &self.context,
                        capability,
                        &reach,
                        &self.blobs,
                        oid,
                        |record| {
                            if record.kind != 11
                                || record.size > fa_notary::report::MAX_FUNCTIONAL_RATE_BYTES as u64
                            {
                                return Err(fa_journal::Refusal::new(
                                    fa_notary::code::SCOPE_UNSUPPORTED,
                                    fa_journal::exit::REFUSAL,
                                    "functional proof requires a bounded canonical Rate document",
                                    "plan §5.2 / §13.3 (exact original valuation evidence)",
                                    "retain the original Rate document cited by the certified journal",
                                ));
                            }
                            Ok(())
                        },
                    ))
                    .await?;
                match read {
                    Ok(fa_journal::DocumentRead::Full(document)) => {
                        rates.push((oid, document.canonical_bytes()?));
                    }
                    Ok(fa_journal::DocumentRead::Redacted(_)) => {
                        return Ok(Err(fa_journal::Refusal::new(
                            fa_notary::code::INLINE_WITHHELD,
                            fa_journal::exit::REFUSAL,
                            "a functional Rate document is withheld by the current disclosure policy",
                            "plan §9.1 / §13.3 (governed exact evidence closure)",
                            "use an authorized full-document capability or replay the certificate within the book",
                        )));
                    }
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            Some((book_spec, rates))
        } else {
            None
        };
        let bodies = match self.query(cx, |db, _| {
            Ok(fa_notary::report::run_bodies(
                db,
                &journal,
                certificate.known_at,
            )?)
        })? {
            Ok(bodies) => bodies,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let bytes = match report {
            ReportBundleCertificate::Summary(certificate) => match certificate.canonical_bytes() {
                Ok(bytes) => bytes,
                Err(refusal) => return Ok(Err(refusal)),
            },
            ReportBundleCertificate::StatementDiff(certificate) => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::StatementTrace(certificate) => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::Native(certificate) => certificate
                .canonical_bytes()
                .map_err(|error| KernelError::Model(error.into()))?,
            ReportBundleCertificate::Aging(certificate) => match certificate.canonical_bytes() {
                Ok(bytes) => bytes,
                Err(refusal) => return Ok(Err(refusal)),
            },
            ReportBundleCertificate::Lots(certificate) => match certificate.canonical_bytes() {
                Ok(bytes) => bytes,
                Err(refusal) => return Ok(Err(refusal)),
            },
            ReportBundleCertificate::Procedure(certificate) => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::DueDateAging(certificate) => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::RollForward(certificate) => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::EquityRollForward(certificate) => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::EquityRollForwardDiff { certificate, .. } => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::CashFlow(certificate) => match certificate.canonical_bytes() {
                Ok(bytes) => bytes,
                Err(refusal) => return Ok(Err(refusal)),
            },
            ReportBundleCertificate::CashFlowPolicy(certificate) => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::SplitCashFlow { certificate, .. } => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::IndirectCashFlow { certificate, .. } => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::AgingReconciliation { certificate, .. } => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::AgingPortfolio { certificate, .. } => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::DueDateAgingReconciliation { certificate, .. } => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::NativeSubledger { certificate, .. } => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            ReportBundleCertificate::ExternalFeed { certificate, .. } => {
                match certificate.canonical_bytes() {
                    Ok(bytes) => bytes,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
        };
        let assembled = if let Some((book_spec, rates)) = &book_source {
            let Some(registries) = registries.as_deref() else {
                return Err(KernelError::Corrupt(
                    "report proof lost its required registry closure".into(),
                )
                .into());
            };
            if consolidation {
                fa_notary::report::assemble_consolidation_with_registries(
                    &journal,
                    &checkpoint,
                    &bytes,
                    certificate.known_at,
                    &bodies,
                    registries,
                    book_spec,
                    rates,
                )
            } else {
                fa_notary::report::assemble_functional_with_registries(
                    &journal,
                    &checkpoint,
                    &bytes,
                    certificate.known_at,
                    &bodies,
                    registries,
                    &earlier_units,
                    book_spec,
                    rates,
                )
            }
        } else {
            match (report, registries.as_deref()) {
                (
                    ReportBundleCertificate::AgingReconciliation { .. }
                    | ReportBundleCertificate::DueDateAgingReconciliation { .. },
                    Some(registries),
                ) => fa_notary::report::assemble_reconciliation_with_registries(
                    &journal,
                    &checkpoint,
                    &bytes,
                    closure_frontier,
                    &bodies,
                    registries,
                ),
                (
                    ReportBundleCertificate::AgingReconciliation { .. }
                    | ReportBundleCertificate::DueDateAgingReconciliation { .. },
                    None,
                ) => {
                    return Ok(Err(fa_journal::Refusal::new(
                        fa_notary::code::SCOPE_UNSUPPORTED,
                        fa_journal::exit::REFUSAL,
                        "portable aging/control reconciliation requires the complete original registry closure",
                        "plan §5.7 / §13.3 (independent reconstruction from the authenticated inputs)",
                        "retain the source certificates' original account, entry-class, unit and foundation registries",
                    )));
                }
                (_, Some(registries)) => fa_notary::report::assemble_with_registries(
                    &journal,
                    &checkpoint,
                    &bytes,
                    closure_frontier,
                    &bodies,
                    registries,
                    &earlier_units,
                ),
                (_, None) => fa_notary::report::assemble(
                    &journal,
                    &checkpoint,
                    &bytes,
                    closure_frontier,
                    &bodies,
                ),
            }
        }?;
        let bundle = match assembled {
            Ok(bundle) => bundle,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let receipt = fa_notary::ProductionReceipt::sign(
            fa_notary::ReceiptBody {
                bundle_digest: bundle.digest,
                producer_principal: principal,
                produced_at_seq: at,
                capability_commitment: commitment,
                time_evidence_oid: checkpoint.checkpoint.body.time_evidence_oid,
            },
            &self.signer,
        )
        .map_err(|error| KernelError::Corrupt(error.to_string()))?
        .canonical_bytes()
        .map_err(|error| KernelError::Model(error.into()))?;
        Ok(Ok(Some(ProducedBundle {
            bundle,
            receipt,
            checkpoint,
            documents: book_source
                .map(|(_, rates)| rates.into_iter().map(|(oid, _)| oid).collect())
                .unwrap_or_default(),
            connector_proofs_omitted: 0,
            signer_proofs_omitted: 0,
            signer_proofs_unretained: 0,
            certification: None,
        })))
    }
}
