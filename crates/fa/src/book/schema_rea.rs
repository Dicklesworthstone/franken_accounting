//! Chart, account roles, recurring schedules, rules, dimensions, consolidation, subledgers, and REA facade methods on [`Book`].

use fa_journal::{AccountSpec, ChartInstalled};
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use super::{Book, Outcome, Store};

impl Book {
    /// Install a chart as one journaled schema effect (plan §4.3).
    pub fn install_chart(
        &mut self,
        accounts: &[AccountSpec],
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<ChartInstalled> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.install_chart(
            &purposes, accounts, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Install a chart as an undated Book-scoped v2 `SchemaControl` (`fa-0hs4.18`):
    /// requires no posting period, writes zero date bytes on disk, and emits no
    /// `_fa_effective_day` mirror.
    pub fn install_chart_undated(
        &mut self,
        accounts: &[AccountSpec],
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<ChartInstalled> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.install_chart_undated(
            &purposes, accounts, principal, idempotency_key, capability,
        )))
    }

    /// Open a new account as a journaled `SchemaChange` (`kind = 2`, plan §5.6).
    #[allow(clippy::too_many_arguments)]
    pub fn open_account(
        &mut self,
        spec: &AccountSpec,
        opened: DateDay,
        closed: Option<DateDay>,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::AccountLifecycleRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.open_account(
            &purposes, spec, opened, closed, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Close an account at `closed_on` as a journaled `SchemaChange` (`kind = 3`, plan §5.6).
    #[allow(clippy::too_many_arguments)]
    pub fn close_account(
        &mut self,
        code: &str,
        closed_on: DateDay,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::AccountLifecycleRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.close_account(
            &purposes, code, closed_on, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Promote a leaf account to a summary account at `promotion_date` as a
    /// journaled `SchemaChange` (`kind = 4`, plan §5.6).
    #[allow(clippy::too_many_arguments)]
    pub fn promote_to_summary(
        &mut self,
        code: &str,
        promotion_date: DateDay,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::AccountLifecycleRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.promote_to_summary(
            &purposes, code, promotion_date, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Give an account the other normal side as a journaled `SchemaChange`
    /// (`kind = 36`, plan §4.3), while nothing recorded rests on the side it has.
    pub fn correct_account_side(
        &mut self,
        code: &str,
        side: fa_money::Side,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::AccountLifecycleRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.correct_account_side(
            &purposes, code, side, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Journal a new v0 book unit (`fa unit add`, plan §4.4, `fa-thp`/`fa-waow`).
    pub fn add_unit(
        &mut self,
        request: &fa_journal::AddUnitRequest,
        principal: VId,
        idempotency_key: &[u8],
        description: Option<&str>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::UnitRegistered> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.add_unit(
            &purposes, request, principal, idempotency_key, description, capability,
        )))
    }

    /// Journal the next lossless precision version of an existing unit
    /// (`fa unit version`, plan §4.4, `fa-thp`).
    pub fn version_unit(
        &mut self,
        request: &fa_journal::VersionUnitRequest,
        principal: VId,
        idempotency_key: &[u8],
        description: Option<&str>,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::UnitRegistered> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.version_unit(
            &purposes, request, principal, idempotency_key, description, capability,
        )))
    }

    /// Read the complete journaled unit evolution state at `known_at` (or HEAD).
    pub fn unit_evolution_state_at(
        &self,
        principal: VId,
        capability: &fa_journal::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::UnitEvolutionState> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.unit_evolution_state_at(
            &purposes, principal, capability, known_at,
        ))
    }

    /// Read the complete journaled unit evolution state at HEAD.
    pub fn unit_evolution_state(
        &self,
        principal: VId,
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::UnitEvolutionState> {
        self.unit_evolution_state_at(principal, capability, None)
    }

    /// Audit the book at HEAD for any already-journaled precision cutover that
    /// violates the `fa-r8zg.18` containment rules (used by `fa doctor`).
    pub fn audit_unsupported_unit_cutovers(
        &self,
        capability: &fa_journal::Capability,
    ) -> Outcome<Vec<fa_journal::unit_evolution::UnsupportedUnitCutover>> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.audit_unsupported_unit_cutovers(
            &purposes, capability,
        ))
    }

    /// Derive a native summary from a retained external-detail Workpaper.
    /// The real posting kernel independently verifies its review, gross effects,
    /// and unique feed/batch identity at publication.
    pub fn prepare_external_subledger(
        &mut self,
        document: fa_model::Oid,
        template: fa_model::EntryPayload,
        capability: &fa_policy::Capability,
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_external_subledger(
            &purposes, document, template, capability,
        )))
    }

    /// Derive only the named external-detail summary for this capability's
    /// own open draft, under its explicit draft branch confinement.
    pub fn prepare_external_subledger_in_draft(
        &mut self,
        capability: &fa_policy::Capability,
        name: &str,
        document: fa_model::Oid,
        template: fa_model::EntryPayload,
    ) -> Outcome<fa_model::EntryPayload> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.prepare_external_subledger_in_draft(
            &purposes, capability, name, document, template,
        )))
    }

    /// Recompute one externally fed summary from its reviewed immutable detail.
    pub fn reconcile_external_subledger_feed(
        &self,
        entry: fa_model::EntryRef,
        known_at: Option<CommitSeq>,
        capability: &fa_policy::Capability,
    ) -> Outcome<crate::ExternalSubledgerReconciliation> {
        with_store!(&self.store, core => core.reconcile_external_subledger_feed(
            &self.purposes(), entry, known_at, capability,
        ))
    }

    /// Compare a reviewed external-feed manifest with every recorded delivery
    /// in its effective window under the caller's current authority.
    pub fn verify_external_feed_manifest(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        document: fa_model::Oid,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::external_subledger::VerifiedFeedManifest> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.verify_external_feed_manifest(
            &purposes, principal, capability, document, known_at,
        )))
    }

    /// Prepare a fixed-effects recurring schedule for independent approval.
    pub fn plan_recurring(
        &self,
        capability: &fa_policy::Capability,
        spec: crate::RecurringSpec,
    ) -> Outcome<crate::RecurringPlan> {
        with_store!(&self.store, core => core.plan_recurring(&self.purposes(), capability, spec))
    }

    /// Publish a recurring schedule whose complete proposal has been approved.
    pub fn create_recurring(
        &mut self,
        capability: &fa_policy::Capability,
        plan: crate::RecurringPlan,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<crate::RecurringRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.create_recurring(
            &purposes, capability, plan, approvals,
        )))
    }

    /// Current recurring schedules, with verified journal-derived progress.
    pub fn recurring_schedules(
        &self,
        capability: &fa_policy::Capability,
    ) -> Outcome<Vec<crate::RecurringView>> {
        with_store!(&self.store, core => core.recurring_schedules(&self.purposes(), capability))
    }

    /// Verified schedule progress and its exact recorded journal prefix.
    pub fn recurring_schedules_at(
        &mut self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<(CommitSeq, Vec<crate::RecurringView>)> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.recurring_schedules_at(&purposes, capability, known_at)
        ))
    }

    /// Find the exact unminted recurring effects through a normal close
    /// period at a retained recorded prefix.
    pub fn discover_recurring_close_inputs(
        &mut self,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: CommitSeq,
        limit: std::num::NonZeroUsize,
    ) -> Outcome<crate::recurring::RecurringCloseInputs> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.discover_recurring_close_inputs(&purposes, capability, period, known_at, limit)
        ))
    }

    /// Rehearse the period's due recurring effects through the native posting
    /// kernel in a new memory book.
    pub fn rehearse_recurring_close(
        &mut self,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: CommitSeq,
    ) -> Outcome<crate::recurring::RecurringCloseRehearsal> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.rehearse_recurring_close(&purposes, capability, period, known_at)
        ))
    }

    /// Rehearse due recurring entries, apply the named drafts in order in the
    /// same scratch book, and return the resulting native trial balance.
    pub fn rehearse_recurring_close_with_drafts(
        &mut self,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: CommitSeq,
        draft_names: Vec<String>,
    ) -> Outcome<crate::recurring::RecurringDraftCloseReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(
            core.rehearse_recurring_close_with_drafts(&purposes, capability, period, known_at, draft_names)
        ))
    }

    /// Stop future recurring effects with a journaled cancellation.
    pub fn cancel_recurring(
        &mut self,
        capability: &fa_policy::Capability,
        name: &str,
        reason: &str,
    ) -> Outcome<crate::RecurringRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.cancel_recurring(
            &purposes, capability, name, reason,
        )))
    }

    /// Designate an AR/AP posting leaf and require party detail on every leg.
    pub fn create_native_subledger(
        &mut self,
        spec: &crate::NativeSubledgerSpec,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::NativeSubledgerRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.create_native_subledger(
            &purposes, spec, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Assign or remove one account role (bead fa-kxc4) under SchemaChange
    /// authority; an account that already holds (or lacks) it writes nothing.
    pub fn record_account_role(
        &mut self,
        spec: &crate::account_role::AccountRoleSpec,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::account_role::AccountRoleRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_account_role(
            &purposes, spec, principal, idempotency_key, capability,
        )))
    }

    /// The account roles held at `known_at` (the head when `None`), with the
    /// prefix they were read at, under current whole-book read authority.
    pub fn account_roles(
        &self,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<(CommitSeq, crate::account_role::AccountRoles)> {
        with_store!(&self.store, core => core.account_roles(
            &self.purposes(), known_at, capability,
        ))
    }

    /// Create one value of a registered dimension (bead fa-ficc) under
    /// SchemaChange authority; an identical retry writes nothing.
    pub fn create_dimension_value(
        &mut self,
        spec: &crate::dimension::DimensionValueSpec,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::dimension::DimensionValueRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.create_dimension_value(
            &purposes, spec, principal, idempotency_key, capability,
        )))
    }

    /// Admit `capability` to change rules before anything is observed.
    pub fn admit_rule_change(
        &self,
        principal: VId,
        capability: &fa_journal::Capability,
    ) -> Outcome<()> {
        with_store!(&self.store, core => core.admit_rule_change(&self.purposes(), principal, capability))
    }

    /// Journal a Canon rule version (bead fa-c34) under `rule_change`
    /// authority; the kernel compiles the source itself.
    pub fn propose_rule_version(
        &mut self,
        source: &str,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::rule::RuleVersionRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.propose_rule_version(
            &purposes, source, principal, idempotency_key, capability,
        )))
    }

    /// Plan activating a rule version from a date (bead fa-c34); nothing is
    /// written. Two independent Human approvers approve its proposal.
    pub fn plan_rule_activation(
        &self,
        capability: &fa_journal::Capability,
        ir_digest: &[u8; 32],
        effective_from: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<crate::rule::RuleActivationPlan> {
        with_store!(&self.store, core => core.plan_rule_activation(
            &self.purposes(), capability, ir_digest, effective_from, idempotency_key,
        ))
    }

    /// Plan activating a rule version for an inclusive date range (bead
    /// fa-r8zg.37); nothing is written.
    pub fn plan_rule_activation_until(
        &self,
        capability: &fa_journal::Capability,
        ir_digest: &[u8; 32],
        effective_from: DateDay,
        effective_until: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<crate::rule::RuleActivationPlan> {
        with_store!(&self.store, core => core.plan_rule_activation_until(
            &self.purposes(), capability, ir_digest, effective_from, effective_until,
            idempotency_key,
        ))
    }

    /// Plan taking a rule name out of force from a date (bead fa-r8zg.37);
    /// nothing is written. Two independent Human approvers approve it.
    pub fn plan_rule_withdrawal(
        &self,
        capability: &fa_journal::Capability,
        rule_name: &str,
        effective_from: DateDay,
        reason: &str,
        idempotency_key: &[u8],
    ) -> Outcome<crate::rule::RuleWithdrawalPlan> {
        with_store!(&self.store, core => core.plan_rule_withdrawal(
            &self.purposes(), capability, rule_name, effective_from, reason, idempotency_key,
        ))
    }

    /// Commit a planned rule withdrawal under the cited approvals.
    pub fn withdraw_rule_name(
        &mut self,
        capability: &fa_journal::Capability,
        plan: crate::rule::RuleWithdrawalPlan,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<crate::rule::RuleWithdrawn> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.withdraw_rule_name(
            &purposes, capability, plan, approvals,
        )))
    }

    /// Commit a planned rule activation under the cited approvals.
    pub fn activate_rule_version(
        &mut self,
        capability: &fa_journal::Capability,
        plan: crate::rule::RuleActivationPlan,
        approvals: Vec<fa_model::ApprovalRef>,
    ) -> Outcome<crate::rule::RuleActivated> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.activate_rule_version(
            &purposes, capability, plan, approvals,
        )))
    }

    /// Prepare a rule-derived posting intent under whole-book read authority.
    /// Nothing is journaled. Pass the sealed intent to `plan` for the ordinary
    /// native rehearsal and review its effects before committing the plan.
    pub fn prepare_rule_entry(
        &self,
        capability: &fa_journal::Capability,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &crate::rule::Inputs,
        idempotency_key: &[u8],
    ) -> Outcome<fa_intents::PostIntent> {
        with_store!(&self.store, core => core.prepare_rule_entry(
            &self.purposes(), capability, ir_digest, event, inputs, idempotency_key,
        ))
    }

    /// Prepare a rule-backed Accrue or Defer using its immutable Adjusting
    /// family, event evidence, declared inputs and optional reversal schedule.
    /// Pass the resulting RuleDerived intent to native planning or posting.
    pub fn prepare_rule_intent(
        &self,
        capability: &fa_journal::Capability,
        kind: crate::rule::RuleIntentKind,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &crate::rule::Inputs,
        idempotency_key: &[u8],
    ) -> Outcome<fa_intents::PostIntent> {
        with_store!(&self.store, core => core.prepare_rule_intent(
            &self.purposes(), capability, kind, ir_digest, event, inputs, idempotency_key,
        ))
    }

    /// Derive only the admitted effects of one named rule and event for an
    /// owned open draft. The capability must hold Post and explicitly name
    /// that draft's branch; no general Read authority is granted.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_rule_entry_in_draft(
        &self,
        capability: &fa_journal::Capability,
        name: &str,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &crate::rule::Inputs,
        idempotency_key: Option<&[u8]>,
    ) -> Outcome<fa_intents::PostIntent> {
        with_store!(&self.store, core => core.prepare_rule_entry_in_draft(
            &self.purposes(), capability, name, ir_digest, event, inputs, idempotency_key,
        ))
    }

    /// Prepare a selected Adjusting rule for Accrue or Defer in the same
    /// confined source boundary. A missing key uses the ordinary derivation
    /// identity; only the completed, admitted RuleDerived intent is returned.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_rule_intent_in_draft(
        &self,
        capability: &fa_journal::Capability,
        name: &str,
        kind: crate::rule::RuleIntentKind,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &crate::rule::Inputs,
        idempotency_key: Option<&[u8]>,
    ) -> Outcome<fa_intents::PostIntent> {
        with_store!(&self.store, core => core.prepare_rule_intent_in_draft(
            &self.purposes(), capability, name, kind, ir_digest, event, inputs, idempotency_key,
        ))
    }

    /// Prepare the complete automatic event group using only the owned draft's
    /// explicitly confined Post source grant. Every member's effects must be
    /// admitted; event and rule catalog metadata remain private.
    pub fn prepare_rule_batch_in_draft(
        &self,
        capability: &fa_journal::Capability,
        name: &str,
        event: VId,
    ) -> Outcome<fa_intents::PostBatch> {
        with_store!(&self.store, core => core.prepare_rule_batch_in_draft(
            &self.purposes(), capability, name, event,
        ))
    }

    /// Prepare a complete group with exact inputs scoped by rule name inside
    /// the owned draft's source grant, without disclosing rule declarations.
    pub fn prepare_rule_batch_with_inputs_in_draft(
        &self,
        capability: &fa_journal::Capability,
        name: &str,
        event: VId,
        inputs: &crate::rule::RuleBatchInputs,
    ) -> Outcome<fa_intents::PostBatch> {
        with_store!(&self.store, core => core.prepare_rule_batch_with_inputs_in_draft(
            &self.purposes(), capability, name, event, inputs,
        ))
    }

    /// Prepare every active matching rule as one complete atomic batch.
    /// A required input or empty matching set refuses before publication.
    /// Native plan/post rechecks selection, authority and every derivation.
    pub fn prepare_rule_batch(
        &self,
        capability: &fa_journal::Capability,
        event: VId,
    ) -> Outcome<crate::rule::PreparedRuleBatch> {
        with_store!(&self.store, core => core.prepare_rule_batch(
            &self.purposes(), capability, event,
        ))
    }

    /// Prepare the complete active selection with exact per-rule inputs.
    /// Native planning and posting reproduce every supplied input and check
    /// that no matching rule was omitted.
    pub fn prepare_rule_batch_with_inputs(
        &self,
        capability: &fa_journal::Capability,
        event: VId,
        inputs: &crate::rule::RuleBatchInputs,
    ) -> Outcome<crate::rule::PreparedRuleBatch> {
        with_store!(&self.store, core => core.prepare_rule_batch_with_inputs(
            &self.purposes(), capability, event, inputs,
        ))
    }

    /// Derive and post a rule version's entry over a recorded event (bead
    /// fa-c34); the kernel re-runs the derivation in the commit.
    pub fn derive_rule_entry(
        &mut self,
        capability: &fa_journal::Capability,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &crate::rule::Inputs,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::Posted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.derive_rule_entry(
            &purposes, capability, ir_digest, event, inputs, idempotency_key,
        )))
    }

    /// The version's run over the event when every leg comes to zero, and
    /// `None` when it derives an entry (bead fa-r8zg.37). Nothing is written.
    pub fn rule_without_entry(
        &self,
        capability: &fa_journal::Capability,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &crate::rule::Inputs,
        idempotency_key: &[u8],
    ) -> Outcome<Option<crate::rule::RuleWithoutEntry>> {
        with_store!(&self.store, core => core.rule_without_entry(
            &self.purposes(), capability, ir_digest, event, inputs, idempotency_key,
        ))
    }

    /// Record that a rule ran over an event and produced no entry; the
    /// kernel re-runs it in the commit.
    pub fn record_rule_no_entry(
        &mut self,
        capability: &fa_journal::Capability,
        run: &crate::rule::RuleWithoutEntry,
    ) -> Outcome<fa_journal::rule::RuleNoEntryRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_rule_no_entry(
            &purposes, capability, run,
        )))
    }

    /// Derive and post a typed rule-backed Accrue or Defer. The native
    /// kernel rechecks the rule's exact effects and caller authority.
    pub fn derive_rule_intent(
        &mut self,
        capability: &fa_journal::Capability,
        kind: crate::rule::RuleIntentKind,
        ir_digest: &[u8; 32],
        event: VId,
        inputs: &crate::rule::Inputs,
        idempotency_key: &[u8],
    ) -> Outcome<fa_journal::Posted> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.derive_rule_intent(
            &purposes, capability, kind, ir_digest, event, inputs, idempotency_key,
        )))
    }

    /// Every activated rule name and its bindings at `known_at`.
    pub fn rule_names(
        &self,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<(CommitSeq, Vec<crate::rule::RuleNameRow>)> {
        with_store!(&self.store, core => core.rule_names(
            &self.purposes(), known_at, capability,
        ))
    }

    /// Every rule version at `known_at` (the head when `None`), with the
    /// prefix read, under current whole-book read authority.
    pub fn rule_versions(
        &self,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<(CommitSeq, Vec<crate::rule::RuleVersionRow>)> {
        with_store!(&self.store, core => core.rule_versions(
            &self.purposes(), known_at, capability,
        ))
    }

    /// The rule a planned activation puts in force, under the authority that
    /// plans it.
    pub fn rule_to_activate(
        &self,
        capability: &fa_journal::Capability,
        ir_digest: &[u8; 32],
    ) -> Outcome<crate::rule::CompiledRule> {
        with_store!(&self.store, core => core.rule_to_activate(
            &self.purposes(), capability, ir_digest,
        ))
    }

    /// The record that last changed the timeline of the rule `name`, read
    /// under the authority that plans the next change.
    pub fn rule_changed_at(
        &self,
        capability: &fa_journal::Capability,
        name: &str,
    ) -> Outcome<Option<CommitSeq>> {
        with_store!(&self.store, core => core.rule_changed_at(
            &self.purposes(), capability, name,
        ))
    }

    /// The rule version addressed by `ir_digest` at `known_at`, if any.
    pub fn rule_version(
        &self,
        ir_digest: &[u8; 32],
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<(CommitSeq, Option<crate::rule::RuleVersionRow>)> {
        with_store!(&self.store, core => core.rule_version(
            &self.purposes(), ir_digest, known_at, capability,
        ))
    }

    /// Every registered kind's dimension value at `known_at` (the head when
    /// `None`), with the prefix read, under current whole-book read authority.
    pub fn dimension_values(
        &self,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<(
        CommitSeq,
        Vec<crate::dimension::DimensionValueRow>,
        crate::dimension::DimensionRequirements,
    )> {
        with_store!(&self.store, core => core.dimension_values(
            &self.purposes(), known_at, capability,
        ))
    }

    /// Close one dimension value from a date (bead fa-ficc) under
    /// SchemaChange authority; a value already closed then writes nothing.
    pub fn close_dimension_value(
        &mut self,
        spec: &crate::dimension::DimensionCloseSpec,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::dimension::DimensionValueRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.close_dimension_value(
            &purposes, spec, principal, idempotency_key, capability,
        )))
    }

    /// Require, or stop requiring, a dimension on one account's legs
    /// (bead fa-ficc) under SchemaChange authority.
    pub fn record_dimension_requirement(
        &mut self,
        spec: &crate::dimension::DimensionRequirementSpec,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::dimension::DimensionRequirementRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_dimension_requirement(
            &purposes, spec, principal, idempotency_key, capability,
        )))
    }

    /// Replace the allowed and forbidden values of one dimension on a
    /// posting account, independently of its required-dimension setting.
    pub fn record_dimension_constraint(
        &mut self,
        spec: &crate::dimension::DimensionConstraintSpec,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::dimension::DimensionConstraintRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_dimension_constraint(
            &purposes, spec, principal, idempotency_key, capability,
        )))
    }

    /// Account-specific dimension value policies at `known_at` (the head
    /// when omitted), under current whole-book read authority.
    pub fn dimension_constraints(
        &self,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<(CommitSeq, Vec<crate::dimension::DimensionConstraintRow>)> {
        with_store!(&self.store, core => core.dimension_constraints(
            &self.purposes(), known_at, capability,
        ))
    }

    /// `selection` over only the legs tagged with `dimension`'s `value` or a
    /// value under it (`fa tb --dimension`), folded literally under current
    /// whole-book read authority.
    pub fn dimension_trial_balance(
        &self,
        selection: &crate::TrialBalanceSelection,
        known_at: Option<CommitSeq>,
        dimension: &str,
        value: &str,
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::dimension::DimensionTrialBalance> {
        with_store!(&self.store, core => core.dimension_trial_balance(
            &self.purposes(), selection, known_at, dimension, value, capability,
        ))
    }

    /// Consolidate the book's legal entities for `period` at `known_at` (the
    /// head when `None`) under current whole-book read authority (plan §12.3).
    pub fn consolidation(
        &self,
        period: &str,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::consolidation::Consolidation> {
        with_store!(&self.store, core => core.consolidation(
            &self.purposes(), period, known_at, capability,
        ))
    }

    /// Load an authenticated, complete native member book at an independently
    /// pinned recorded frontier for mapped multi-book consolidation.
    pub fn consolidation_source(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::consolidation::native_multi_book::NativeConsolidationSource> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.consolidation_source(
            &purposes, principal, capability, period, known_at,
        )))
    }

    /// Load a foreign-functional member from retained Rate documents and
    /// native historical equity, with a verified inception or predecessor.
    pub fn consolidation_source_with_translation(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: Option<CommitSeq>,
        selection: &crate::consolidation::native_multi_book::NativeCurrentRateSelection,
    ) -> Outcome<crate::consolidation::native_multi_book::NativeConsolidationSource> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.consolidation_source_with_translation(
            &purposes, principal, capability, period, known_at, selection,
        )))
    }

    /// Load one native member with explicit report pair associations and
    /// optional retained translation evidence. No caller balances are accepted.
    pub fn consolidation_source_selected(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: Option<CommitSeq>,
        selection: &crate::consolidation::native_multi_book::NativeConsolidationSelection,
    ) -> Outcome<crate::consolidation::native_multi_book::NativeConsolidationSource> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.consolidation_source_selected(
            &purposes, principal, capability, period, known_at, selection,
        )))
    }

    /// Apply this group's native chart, roles and ownership graph to complete
    /// independently pinned member books. No elimination or approval is posted.
    pub fn consolidate_member_books(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: Option<CommitSeq>,
        members: &[crate::consolidation::native_multi_book::NativeConsolidationMember],
    ) -> Outcome<crate::consolidation::native_multi_book::NativeMultiBookConsolidation> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.consolidate_member_books(
            &purposes, principal, capability, period, known_at, members,
        )))
    }

    /// Bind each active ownership relationship to its historical group
    /// investment account before the shared elimination and NCI computation.
    pub fn consolidate_member_books_selected(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: Option<CommitSeq>,
        members: &[crate::consolidation::native_multi_book::NativeConsolidationMember],
        selection: &crate::consolidation::native_multi_book::NativeGroupSelection,
    ) -> Outcome<crate::consolidation::native_multi_book::NativeMultiBookConsolidation> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.consolidate_member_books_selected(
            &purposes, principal, capability, period, known_at, members, selection,
        )))
    }

    /// Select reviewed acquisition Workpapers at the reporting-book prefix.
    #[allow(clippy::too_many_arguments)]
    pub fn consolidate_member_books_with_acquisitions(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: Option<CommitSeq>,
        members: &[crate::consolidation::native_multi_book::NativeConsolidationMember],
        selection: &crate::consolidation::native_multi_book::NativeGroupSelection,
        documents: &[fa_model::Oid],
    ) -> Outcome<crate::consolidation::native_multi_book::NativeMultiBookConsolidation> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.consolidate_member_books_with_acquisitions(
            &purposes, principal, capability, period, known_at, members, selection, documents,
        )))
    }

    /// Retain the exact native elimination journal as a reporting-book
    /// Workpaper. This records evidence without changing monetary balances.
    pub fn retain_elimination_journal(
        &mut self,
        capability: &fa_policy::Capability,
        journal: &crate::consolidation::native_multi_book::NativeEliminationJournal,
    ) -> Outcome<fa_journal::DocumentAdded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.retain_elimination_journal(
            &purposes, capability, journal,
        )))
    }

    /// Verify a retained Workpaper against the native replay and its
    /// independent Human review at the current evidence frontier.
    pub fn verify_elimination_journal(
        &mut self,
        capability: &fa_policy::Capability,
        journal: &crate::consolidation::native_multi_book::NativeEliminationJournal,
        document: fa_model::Oid,
    ) -> Outcome<crate::consolidation::native_multi_book::EliminationReview> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.verify_elimination_journal(
            &purposes, capability, journal, document,
        )))
    }

    /// Plan or certify a replayed group statement set under an independent
    /// Human approval. Both native journals must have the same predecessor.
    pub fn certify_member_books(
        &mut self,
        capability: &fa_policy::Capability,
        journal: &crate::consolidation::native_multi_book::NativeEliminationJournal,
        reporting: &crate::consolidation::native_multi_book::NativeReportingJournal,
        document: fa_model::Oid,
        review_digest: fa_model::Oid,
        approval: Option<VId>,
    ) -> Outcome<crate::consolidation::native_multi_book::GroupCertification> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_member_books(
            &purposes, capability, journal, reporting, document, review_digest, approval,
        )))
    }

    /// Plan or certify a range of consecutive certified months under one
    /// more independent Human approval (fa-bfrg). Each month's certificate
    /// is regenerated from the journals the range replayed.
    pub fn certify_member_book_range(
        &mut self,
        capability: &fa_policy::Capability,
        label: &str,
        months: &[crate::consolidation::native_multi_book::GroupRangeMonth<'_>],
        approval: Option<VId>,
    ) -> Outcome<crate::consolidation::native_multi_book::GroupRangeCertification> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_member_book_range(
            &purposes, capability, label, months, approval,
        )))
    }

    /// Consolidate in the historical book's shared functional currency,
    /// using independently verified retained valuations. Whole-book Read
    /// authority is required before loading complete source history.
    pub fn functional_consolidation(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::consolidation::FunctionalConsolidation> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_consolidation(
            &purposes, principal, capability, period, known_at,
        )))
    }

    /// Certify the exact functional group report, its Rate sources and
    /// valuation laws under current whole-book Read and Produce authority.
    pub fn certify_functional_consolidation(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_consolidation(
            &purposes, principal, capability, period, known_at,
        )))
    }

    /// Consolidate over a fiscal year, a quarter or a range of periods and,
    /// if asked for, its comparative range (fa-zynl), native or in the
    /// shared functional currency, under the authority one period needs.
    pub fn consolidation_range(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        selection: &crate::consolidation::ConsolidationRangeSelection,
        functional: bool,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::consolidation::ConsolidationRange> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.consolidation_range(
            &purposes, principal, capability, selection, functional, known_at,
        )))
    }

    /// Certify a functional range consolidation at a retained clock instant.
    pub fn certify_functional_consolidation_range_at_instant(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        selection: &crate::consolidation::ConsolidationRangeSelection,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_consolidation_range_at_instant(
            &purposes, principal, capability, selection, requested_utc_ns,
        )))
    }

    /// Certify a functional consolidation at a retained clock instant,
    /// including the TimeEvidence used to select its journal prefix.
    pub fn certify_functional_consolidation_at_instant(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        period: &str,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedReport> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_consolidation_at_instant(
            &purposes, principal, capability, period, requested_utc_ns,
        )))
    }

    /// Read journaled native subledgers at one prefix under current authority.
    pub fn native_subledgers(
        &self,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<Vec<crate::NativeSubledger>> {
        with_store!(&self.store, core => core.native_subledgers(
            &self.purposes(), known_at, capability,
        ))
    }

    /// Compare the exact party detail with the independent control-leaf fold.
    pub fn reconcile_native_subledger(
        &self,
        code: &str,
        effective_through: DateDay,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<crate::NativeSubledgerReconciliation> {
        with_store!(&self.store, core => core.reconcile_native_subledger(
            &self.purposes(), code, effective_through, known_at, capability,
        ))
    }

    /// Certify the complete native party detail and independent control fold.
    pub fn certify_native_subledger(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::NativeSubledgerRequest,
    ) -> Outcome<crate::CertifiedNativeSubledger> {
        with_store!(&self.store, core => core.certify_native_subledger(
            &self.purposes(), principal, capability, request,
        ))
    }

    /// Replay an original certificate against independently retained scope.
    pub fn replay_native_subledger(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::NativeSubledgerCertificate,
        expected: &crate::NativeSubledgerRequest,
    ) -> Outcome<crate::NativeSubledgerReconciliation> {
        with_store!(&self.store, core => core.replay_native_subledger(
            &self.purposes(), principal, capability, certificate, expected,
        ))
    }

    /// Attribute a native reconciliation's later changes to journal entries.
    pub fn native_subledger_certificate_status(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::NativeSubledgerCertificate,
    ) -> Outcome<crate::CertificateStatus> {
        with_store!(&self.store, core => core.native_subledger_certificate_status(
            &self.purposes(), principal, capability, certificate,
        ))
    }

    /// Journal and materialize a `Party` vertex (`SchemaChange` `kind = 5`, plan §4.5, bead `fa-l2h`).
    #[allow(clippy::too_many_arguments)]
    pub fn create_party(
        &mut self,
        spec: &fa_model::PartySpec,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.create_party(
            &purposes, spec, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Journal and materialize an `Instrument` vertex (`SchemaChange` `kind = 6`, plan §4.5, bead `fa-l2h`).
    #[allow(clippy::too_many_arguments)]
    pub fn create_instrument(
        &mut self,
        spec: &fa_model::InstrumentSpec,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.create_instrument(
            &purposes, spec, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Journal and materialize a `LegalEntity` vertex (plan §4.1, §4.5).
    pub fn create_legal_entity(
        &mut self,
        spec: &fa_model::LegalEntityFullSpec,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.create_legal_entity(
            &purposes, spec, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Journal an immutable reviewed acquisition-date consolidation allocation
    /// (plan §12.3, bead `fa-consolidation-acquisition-allocation-7jbc`).
    pub fn record_acquisition_allocation(
        &mut self,
        spec: &fa_journal::AcquisitionAllocationSpec,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::AcquisitionAllocationRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_acquisition_allocation(
            &purposes, spec, principal, idempotency_key, capability,
        )))
    }

    /// Read admitted acquisition-date consolidation allocations at `known_at`
    /// (or HEAD), enforcing whole-book read authority first (Doctrine #8).
    pub fn acquisition_allocations_at(
        &self,
        known_at: Option<CommitSeq>,
        capability: &fa_journal::Capability,
    ) -> Outcome<Vec<fa_journal::AcquisitionAllocationControl>> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.acquisition_allocations_at(
            &purposes, known_at, capability,
        ))
    }

    /// Journal an `ExternalId` bound to an existing party, legal entity or
    /// instrument (plan §4.5).
    pub fn bind_external_id(
        &mut self,
        binding: &fa_model::ExternalIdBinding,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.bind_external_id(
            &purposes, binding, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Journal a party's replacement identifier set (plan §4.5).
    pub fn update_party_identifiers(
        &mut self,
        update: &fa_model::PartyIdentifierUpdate,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.update_party_identifiers(
            &purposes, update, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Journal a valid-time relationship edge between two parties or legal
    /// entities (plan §4.5).
    pub fn record_relationship(
        &mut self,
        spec: &fa_model::RelationshipSpec,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_relationship(
            &purposes, spec, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Journal a deposit's Part 370 participant profile (`SchemaChange`
    /// `kind = 23`, plan §15.6 workflow 3, bead `fa-p370`).
    pub fn record_deposit_profile(
        &mut self,
        spec: &fa_model::DepositProfileSpec,
        principal: VId,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_deposit_profile(
            &purposes, spec, principal, idempotency_key, capability,
        )))
    }

    /// The participant that says an event happened to the book's company
    /// `entity`, for [`Self::record_event`] and under the authority it needs.
    /// A rule's entry posts for that company (bead fa-ghl7).
    pub fn event_company(
        &self,
        principal: VId,
        capability: &fa_journal::Capability,
        entity: &str,
    ) -> Outcome<VId> {
        let purposes = self.purposes();
        with_store!(&self.store, core => core.event_company(&purposes, principal, capability, entity))
    }

    /// Journal and materialize an REA economic `Event` vertex (`SchemaChange` `kind = 11`,
    /// plan §4.1 `Event`, §4.5, FA-INV-05, bead `fa-f3bo`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_event(
        &mut self,
        spec: &fa_model::EventSpec,
        principal: VId,
        effective_date: DateDay,
        idempotency_key: &[u8],
        capability: &fa_journal::Capability,
    ) -> Outcome<fa_journal::ReaControlRecorded> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.record_event(
            &purposes, spec, principal, effective_date, idempotency_key, capability,
        )))
    }

    /// Rebuild and verify the book's REA graph snapshot at `known_at`
    /// (`None` = head) under read authority (Doctrine 8).
    pub fn rea_snapshot(
        &self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_journal::ReaSnapshot> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        scope.rea_snapshot(known_at)
    }

    /// List committed REA economic events at `known_at` (`None` = head), ordered by `(occurred_on, code)`.
    pub fn events(
        &self,
        capability: &fa_policy::Capability,
        known_at: Option<CommitSeq>,
    ) -> Outcome<Vec<fa_journal::EventRow>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.events(&scope.purposes, Some(seq)))?,
        ))
    }

    /// Read a committed REA economic event by `vid` at `known_at` (`None` = head, Doctrine 8).
    pub fn read_event(
        &self,
        capability: &fa_policy::Capability,
        vid: VId,
        known_at: Option<CommitSeq>,
    ) -> Outcome<Option<fa_journal::EventRow>> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.read_event(&scope.purposes, vid, Some(seq)))?,
        ))
    }
}
