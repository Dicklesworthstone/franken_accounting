//! FX revaluation, translation/remeasurement, year-end closing, balance allocation, and settlement review facade methods on [`Book`].

use fa_time::DateDay;
use fgdb_types::CommitSeq;

use super::{ApprovalSigningRequest, Book, Outcome, Store};

impl Book {
    /// Install complete additive routes for period-end FX revaluation.
    pub fn set_fx_revaluation_routes(
        &mut self,
        request: crate::FxRevaluationRoutesRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::FxRevaluationRoutesRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.set_fx_revaluation_routes(&purposes, request, capability)
        ))
    }

    /// Read journaled FX routes at an effective date and recorded prefix.
    pub fn fx_revaluation_routes_at(
        &mut self,
        effective_date: DateDay,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<crate::FxRevaluationRoutes>> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.fx_revaluation_routes_at(&purposes, effective_date, known_at, capability)
        ))
    }

    /// List the routed account/entity scopes requiring closing-rate selection.
    pub fn fx_close_inventory_at(
        &mut self,
        period: &str,
        known_at: CommitSeq,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::FxCloseInventory> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.fx_close_inventory_at(&purposes, period, known_at, capability)
        ))
    }

    /// Prepare one native revaluation per required scope at the same prefix.
    pub fn prepare_fx_close_at(
        &mut self,
        period: &str,
        known_at: CommitSeq,
        bindings: &[crate::FxCloseRateBinding],
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<crate::PreparedFxRevaluation>> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_fx_close_at(&purposes, period, known_at, bindings, capability, &mut budget)
        ))
    }

    /// Derive a period-end adjustment from immutable exposure and carrying
    /// values. Retain its PostIntent for review; ordinary planning and posting
    /// independently reproduce the basis and guard publication.
    pub fn prepare_fx_revaluation(
        &mut self,
        request: &crate::FxRevaluationRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PreparedFxRevaluation> {
        self.prepare_fx_revaluation_at(request, None, capability)
    }

    /// Derive a native period-end revaluation at a chosen recorded prefix
    /// under current authority. With no selector, derive at HEAD.
    pub fn prepare_fx_revaluation_at(
        &mut self,
        request: &crate::FxRevaluationRequest,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PreparedFxRevaluation> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_fx_revaluation_at(&purposes, request, known_at, capability, &mut budget)
        ))
    }

    /// Fold journal-derived balances and execute current-rate FX translation
    /// (`ASC 830-30 / IAS 21.39`, plan §12.4) with immediate byte-for-byte
    /// certificate replay and optional review-only CTA recycling proposal.
    pub fn translate_fx_period(
        &mut self,
        request: &crate::FxTranslationRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::FxTranslationOutcome> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.translate_fx_period(&purposes, request, capability, &mut budget)
        ))
    }

    /// Fold journal-derived balances and execute temporal-method FX
    /// remeasurement (`ASC 830-10-45-17 / IAS 21.23`, plan §12.4) with
    /// immediate byte-for-byte certificate replay and optional review-only
    /// remeasurement entry proposal.
    pub fn remeasure_fx_period(
        &mut self,
        request: &crate::FxRemeasurementRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::FxRemeasurementOutcome> {
        let purposes = self.purposes();
        let arithmetic = self.root.restrict::<asupersync::cx::cap::None>();
        let mut budget = fa_money::rate::ArithmeticBudget::new(
            &arithmetic,
            fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
            4096,
        );
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.remeasure_fx_period(&purposes, request, capability, &mut budget)
        ))
    }

    /// Install the complete effective-dated nominal-to-equity routing map.
    pub fn set_closing_routes(
        &mut self,
        request: fa_journal::chart::ClosingRoutesRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::chart::ClosingRoutesRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.set_closing_routes(&purposes, request, capability)
        ))
    }

    /// Read routing history under current whole-book read authority.
    pub fn closing_routes_at(
        &self,
        effective_date: DateDay,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<Option<fa_journal::chart::ClosingRoutes>> {
        let purposes = self.purposes();
        with_store!(&self.store, core =>
            core.closing_routes_at(&purposes, effective_date, known_at, capability)
        )
    }

    /// Prepare an exact first close or delta-only reclose without publishing.
    /// Seal its proposal once, retain a PostIntent for independent approval,
    /// and use plan/commit_plan for ordinary native admission and publication.
    pub fn prepare_year_end_close(
        &mut self,
        request: &fa_journal::closing::YearEndCloseRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::closing::PreparedYearEndClose> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_year_end_close(&purposes, request, capability))
        )
    }

    /// Prepare an exact close review for a dedicated draft under Read and
    /// Post. Native publication still needs an independent promoter holding
    /// Approve and Close; the planner gains no trunk authority.
    pub fn prepare_year_end_close_for_draft(
        &mut self,
        request: &fa_journal::closing::YearEndCloseRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::closing::PreparedYearEndClose> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_year_end_close_for_draft(&purposes, request, capability))
        )
    }

    /// Prepare the exact residual of a Locked year for one dedicated case.
    /// Retain it in a scenario, rehearse and dual-approve that case, then use
    /// post_case; a standalone plan cannot publish this Locked-period close.
    pub fn prepare_year_end_close_for_case(
        &mut self,
        request: &fa_journal::closing::YearEndCloseRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::closing::PreparedYearEndClose> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_year_end_close_for_case(&purposes, request, capability))
        )
    }

    /// Prepare a derived year-end reclose on an already-materialized
    /// `open-for-scenario` scratch book (`fa-r8zg.39` item 5).
    pub(crate) fn prepare_year_end_close_for_open_scenario_db(
        &mut self,
        request: &fa_journal::closing::YearEndCloseRequest,
        capability: &fa_policy::Capability,
        open_periods_from: fa_time::DateDay,
    ) -> Outcome<fa_journal::closing::PreparedYearEndClose> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.prepare_year_end_close_for_open_scenario(
                &purposes,
                request,
                capability,
                open_periods_from,
            ))
        )
    }

    /// Check zero nominal balances at the last close and expose later deltas.
    pub fn verify_year_end_close(
        &mut self,
        fiscal_year: i32,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::closing::YearEndCloseVerification> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.verify_year_end_close(&purposes, fiscal_year, known_at, capability))
        )
    }

    /// Authenticate a closed fiscal-year basis, including both nominal
    /// currencies and retained functional amounts. This read records no task.
    pub fn verify_year_end_close_checkpoint(
        &mut self,
        fiscal_year: i32,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::closing::YearEndCloseCheckpoint> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.verify_year_end_close_checkpoint(&purposes, fiscal_year, known_at, capability)))
    }

    /// Derive a period-balance allocation instruction from the immutable journal
    /// for the posting that will carry `idempotency_key`.
    pub fn prepare_balance_allocation(
        &mut self,
        request: &crate::BalanceAllocationRequest,
        idempotency_key: &[u8],
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PreparedBalanceAllocation> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_balance_allocation(&purposes, request, idempotency_key, capability)))
    }

    /// Revalidate a source-bound balance allocation review and rehearse through the real kernel.
    pub fn plan_balance_allocation(
        &mut self,
        review: &crate::BalanceAllocationReview,
        expected_digest: [u8; 32],
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_balance_allocation(
            &purposes,
            review,
            expected_digest,
            approvals,
            capability,
        )))
    }

    /// Revalidate the selected balance and rehearse an intake for its exact
    /// allocation Workpaper if it is absent. Publication takes the saved plan.
    pub fn plan_balance_allocation_with_driver(
        &mut self,
        review: &crate::BalanceAllocationReview,
        expected_digest: [u8; 32],
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_balance_allocation_mode(
            &purposes,
            review,
            expected_digest,
            approvals,
            capability,
            true,
        )))
    }

    /// Record an approval from a restored source-bound balance allocation review.
    pub fn approve_balance_allocation(
        &mut self,
        review: &crate::BalanceAllocationReview,
        expected_digest: [u8; 32],
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_balance_allocation(
            &purposes,
            review,
            expected_digest,
            capability,
        )))
    }

    /// Prepare a single-leg open-item settlement against the current HEAD snapshot.
    pub fn prepare_settlement(
        &mut self,
        request: crate::SettlementPostRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PreparedSettlement> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_settlement(&purposes, request, capability)))
    }

    /// Prepare and rehearse a single-leg open-item settlement through the real kernel.
    pub fn plan_settlement(
        &mut self,
        request: crate::SettlementPostRequest,
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::SettlementPostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_settlement(
            &purposes,
            request,
            approvals,
            capability,
        )))
    }

    /// Rehearse an exact prepared single-leg settlement through the real kernel.
    pub fn plan_prepared_settlement(
        &mut self,
        prepared: crate::PreparedSettlement,
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::SettlementPostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_prepared_settlement(
            &purposes,
            prepared,
            approvals,
            capability,
        )))
    }

    /// Revalidate a saved single-leg settlement review against current HEAD.
    pub fn refresh_settlement_review(
        &mut self,
        review: &crate::SettlementReview,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PreparedSettlement> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.refresh_settlement_review(&purposes, review, capability)))
    }

    /// Revalidate a saved single-leg settlement review and rehearse through the real kernel.
    pub fn plan_settlement_review(
        &mut self,
        review: &crate::SettlementReview,
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::SettlementPostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_settlement_review(
            &purposes,
            review,
            approvals,
            capability,
        )))
    }

    /// Record an approval of an exact saved single-leg settlement review.
    pub fn approve_settlement_review(
        &mut self,
        review: &crate::SettlementReview,
        expected_review_digest: [u8; 32],
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_settlement_review(
            &purposes,
            review,
            expected_review_digest,
            capability,
        )))
    }

    /// Prepare client signing for a saved single-payment settlement after
    /// validating its current open-item basis. No approval is published.
    pub fn prepare_settlement_approval_signature(
        &mut self,
        review: &crate::SettlementReview,
        expected_review_digest: [u8; 32],
        capability: &fa_policy::Capability,
    ) -> Outcome<ApprovalSigningRequest> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_settlement_approval_signature(
            &purposes, review, expected_review_digest, capability,
        )))
    }

    /// Recheck the exact saved settlement, then verify and record the
    /// reviewer's detached signature under current authority.
    pub fn approve_settlement_detached(
        &mut self,
        review: &crate::SettlementReview,
        expected_review_digest: [u8; 32],
        capability: &fa_policy::Capability,
        signature: fa_policy::PrincipalSignature,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_settlement_detached(
            &purposes, review, expected_review_digest, capability, signature,
        )))
    }

    /// Prepare a multi-leg open-item settlement group against the current HEAD snapshot.
    pub fn prepare_settlement_group(
        &mut self,
        request: crate::SettlementGroupRequest,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PreparedSettlementGroup> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_settlement_group(&purposes, request, capability)))
    }

    /// Prepare and rehearse a multi-leg open-item settlement group through the real kernel.
    pub fn plan_settlement_group(
        &mut self,
        request: crate::SettlementGroupRequest,
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::SettlementGroupPostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_settlement_group(
            &purposes,
            request,
            approvals,
            capability,
        )))
    }

    /// Rehearse an exact prepared multi-leg settlement group through the real kernel.
    pub fn plan_prepared_settlement_group(
        &mut self,
        prepared: crate::PreparedSettlementGroup,
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::SettlementGroupPostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_prepared_settlement_group(
            &purposes,
            prepared,
            approvals,
            capability,
        )))
    }

    /// Revalidate a saved multi-leg settlement group review against current HEAD.
    pub fn refresh_settlement_group_review(
        &mut self,
        review: &crate::SettlementGroupReview,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::PreparedSettlementGroup> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.refresh_settlement_group_review(&purposes, review, capability)))
    }

    /// Revalidate a saved multi-leg settlement group review and rehearse through the real kernel.
    pub fn plan_settlement_group_review(
        &mut self,
        review: &crate::SettlementGroupReview,
        approvals: Vec<fa_model::ApprovalRef>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::SettlementGroupPostPlan> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.plan_settlement_group_review(
            &purposes,
            review,
            approvals,
            capability,
        )))
    }

    /// Record an approval of an exact saved multi-leg settlement group review.
    pub fn approve_settlement_group_review(
        &mut self,
        review: &crate::SettlementGroupReview,
        expected_review_digest: [u8; 32],
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_settlement_group_review(
            &purposes,
            review,
            expected_review_digest,
            capability,
        )))
    }

    /// Prepare the reviewer's signing request for the complete settlement group.
    pub fn prepare_settlement_group_approval_signature(
        &mut self,
        review: &crate::SettlementGroupReview,
        expected_review_digest: [u8; 32],
        capability: &fa_policy::Capability,
    ) -> Outcome<ApprovalSigningRequest> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_settlement_group_approval_signature(
            &purposes, review, expected_review_digest, capability,
        )))
    }

    /// Check every group allocation, then record one signature over the complete entry.
    pub fn approve_settlement_group_detached(
        &mut self,
        review: &crate::SettlementGroupReview,
        expected_review_digest: [u8; 32],
        capability: &fa_policy::Capability,
        signature: fa_policy::PrincipalSignature,
    ) -> Outcome<fa_journal::Approved> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.approve_settlement_group_detached(
            &purposes, review, expected_review_digest, capability, signature,
        )))
    }
}
