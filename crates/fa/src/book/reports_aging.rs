//! Open items, lots, general ledger, roll-forwards, aging schedules, summary trial balance, statement diffs/traces, and cash flow facade methods on [`Book`].

use fa_registers::OpenItem;
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use super::{Book, BookError, Outcome, Store};

impl Book {
    /// Open items (plan §5.7): every leg of a live posted entry, optionally
    /// on one account, with its applications and open amount.
    pub fn open_items(
        &self,
        account: Option<VId>,
        known_at: Option<CommitSeq>,
    ) -> Result<Vec<OpenItem>, BookError> {
        with_store!(&self.store, core => core.open_items(&self.purposes(), account, known_at))
    }

    /// Fold open items together with the account metadata visible at the same
    /// sequence (Doctrine 8). The resolved coordinate and optional account
    /// filter are part of the report, so historical rendering never consults
    /// today's chart.
    pub fn open_items_report(
        &self,
        capability: &fa_policy::Capability,
        account: Option<VId>,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::OpenItemsReport> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq =
            match scope.admit_report(&crate::ReportSelection::OpenItems { account }, known_at)? {
                Ok(seq) => seq,
                Err(refusal) => return Ok(Err(refusal)),
            };
        Ok(Ok(
            with_store!(&self.store, core => core.open_items_report(&scope.purposes, account, Some(seq)))?,
        ))
    }

    /// Fold cost-basis lots and `RELIEVES {quantity, cost}` edges for an `AnyUnit` account (plan §6.5, `fa-2ly`, Doctrine 8).
    pub fn lots(
        &self,
        capability: &fa_policy::Capability,
        account: VId,
        effective_through: Option<DateDay>,
        known_at: Option<CommitSeq>,
    ) -> Outcome<fa_registers::LotsReport> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_whole_book(known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.lots(&scope.purposes, account, effective_through, Some(seq)))?,
        ))
    }

    /// Read complete selected general-ledger detail at one retained prefix.
    /// This synchronous adapter delegates to the same AsyncBook implementation
    /// used by lab and embedded callers; no alternate report semantics exist.
    pub fn general_ledger(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
    ) -> Outcome<crate::GeneralLedger> {
        with_store!(&self.store, core => core.general_ledger(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify the native retained-history source before deriving ledger detail.
    /// The returned source certificate is the existing roll-forward certificate,
    /// not a second certificate format.
    pub fn certify_general_ledger(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
    ) -> Outcome<crate::general_ledger::CertifiedGeneralLedger> {
        with_store!(&self.store, core => core.certify_general_ledger(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Replay a certified ledger only after binding it to an independently
    /// supplied expected request under current read authority.
    pub fn replay_general_ledger(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        source: &crate::roll_forward::RollForwardCertificate,
        expected: &crate::RollForwardRequest,
    ) -> Outcome<crate::GeneralLedger> {
        with_store!(&self.store, core => core.replay_general_ledger(
            &self.purposes(), principal, capability, source, expected
        ))
    }

    /// Render the selected ledger as bounded JSONL after replaying the complete
    /// native source certificate. Produce authority is required by the async core.
    pub fn general_ledger_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        source: &crate::roll_forward::RollForwardCertificate,
        expected: &crate::RollForwardRequest,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.general_ledger_jsonl(
            &self.purposes(), principal, capability, source, expected
        ))
    }

    /// Selected cash detail as bounded JSONL, only after replaying the
    /// certificate against the independently expected request and definition.
    pub fn cash_flow_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::CashFlowCertificate,
        expected: &crate::RollForwardRequest,
        expected_definition: &crate::CashFlowDefinition,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.cash_flow_jsonl(
            &self.purposes(), principal, capability, certificate, expected, expected_definition
        ))
    }

    /// The aging workpaper plus control rows and conclusion, as bounded JSONL,
    /// only after both sources replay against the expected question.
    pub fn effective_date_aging_reconciliation_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::AgingReconciliationCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.effective_date_aging_reconciliation_jsonl(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Complete selected-account portfolio detail as bounded JSONL, only after
    /// both sources, scope and coverage replay against the expected request.
    pub fn aging_portfolio_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::aging::portfolio::AgingPortfolioCertificate,
        expected: &crate::aging::portfolio::AgingPortfolioRequest,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.aging_portfolio_jsonl(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Replay an aging certificate only for the recipient's own fixed question:
    /// account (or the whole book), cutoff, recorded sequence and buckets.
    pub fn replay_effective_date_aging_for(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::AgingCertificate,
        expected: &crate::AgingRequest,
    ) -> Outcome<crate::EffectiveDateAging> {
        with_store!(&self.store, core => core.replay_effective_date_aging_for(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// The aging workpaper as bounded JSONL, only after the recipient-bound replay.
    pub fn effective_date_aging_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::AgingCertificate,
        expected: &crate::AgingRequest,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.effective_date_aging_jsonl(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Contractual due-date aging as bounded JSONL after recipient-bound replay.
    /// Scheduled installments and unscheduled obligations remain distinct.
    pub fn due_date_aging_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::DueDateAgingCertificate,
        expected: &crate::AgingRequest,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.due_date_aging_jsonl(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// A statement trace as bounded JSONL, only after every source and link replays.
    pub fn statement_trace_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::StatementTraceCertificate,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.statement_trace_jsonl(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// A statement comparison's bounded review package (JSONL and Markdown),
    /// only after the comparison and both of its sources replay.
    pub fn statement_diff_workpaper(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::StatementDiffCertificate,
    ) -> Outcome<crate::StatementDiffWorkpaper> {
        with_store!(&self.store, core => core.statement_diff_workpaper(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Produce a historical account lead schedule under current whole-book read authority.
    pub fn roll_forward(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
    ) -> Outcome<crate::RollForward> {
        with_store!(&self.store, core => core.roll_forward(
            &self.purposes(), principal, capability, request
        ))
    }

    /// The Statement of Changes in Equity over the equity, revenue and expense lead schedule at one recorded prefix.
    pub fn equity_roll_forward(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::EquityRollForwardRequest,
    ) -> Outcome<crate::EquityRollForwardReport> {
        with_store!(&self.store, core => core.equity_roll_forward(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify the complete equity statement and its explicit classification roles.
    pub fn certify_equity_roll_forward(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::EquityRollForwardRequest,
    ) -> Outcome<crate::CertifiedEquityRollForward> {
        with_store!(&self.store, core => core.certify_equity_roll_forward(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Replay only the independently expected equity scope and classification.
    pub fn replay_equity_roll_forward(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::EquityRollForwardCertificate,
        expected: &crate::EquityRollForwardRequest,
    ) -> Outcome<crate::EquityRollForwardReport> {
        with_store!(&self.store, core => core.replay_equity_roll_forward(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Read exact changes between two original equity certificates under
    /// current authority and an independently selected common question.
    pub fn diff_equity_roll_forward_certificates(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        before: &crate::EquityRollForwardCertificate,
        after: &crate::EquityRollForwardCertificate,
        expected: &crate::EquityRollForwardDiffRequest,
    ) -> Outcome<crate::EquityRollForwardDiff> {
        with_store!(&self.store, core => core.diff_equity_roll_forward_certificates(
            &self.purposes(), principal, capability, before, after, expected
        ))
    }

    /// Certify all fifteen equity row deltas, preserving the original source
    /// certificates and their complete movement/case provenance.
    pub fn compare_equity_roll_forward_certificates(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        before: &crate::EquityRollForwardCertificate,
        after: &crate::EquityRollForwardCertificate,
        expected: &crate::EquityRollForwardDiffRequest,
    ) -> Outcome<crate::CertifiedEquityRollForwardDiff> {
        with_store!(&self.store, core => core.compare_equity_roll_forward_certificates(
            &self.purposes(), principal, capability, before, after, expected
        ))
    }

    /// Replay both original v2 equity sources and the signed comparison against
    /// independent dates, units, owner-account roles and fixed frontiers.
    pub fn replay_equity_roll_forward_diff(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::EquityRollForwardDiffCertificate,
        expected: &crate::EquityRollForwardDiffRequest,
    ) -> Outcome<crate::EquityRollForwardDiff> {
        with_store!(&self.store, core => core.replay_equity_roll_forward_diff(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Certify an exact lead schedule against its native chart, journal, migration and registry closure.
    pub fn certify_roll_forward(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
    ) -> Outcome<crate::CertifiedRollForward> {
        with_store!(&self.store, core => core.certify_roll_forward(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Replay a certified roll-forward at its original prefix under current read authority.
    pub fn replay_roll_forward(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::RollForwardCertificate,
    ) -> Outcome<crate::RollForward> {
        with_store!(&self.store, core => core.replay_roll_forward(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Replay a certified roll-forward only after binding it to an
    /// independently supplied expected request with a fixed prefix.
    pub fn replay_roll_forward_for(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::RollForwardCertificate,
        expected: &crate::RollForwardRequest,
    ) -> Outcome<crate::RollForward> {
        with_store!(&self.store, core => core.replay_roll_forward_for(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// The lead schedule as bounded JSONL, only after the certificate replays
    /// against the expected request. Produce authority is required by the core.
    pub fn roll_forward_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::RollForwardCertificate,
        expected: &crate::RollForwardRequest,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.roll_forward_jsonl(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Fold open items through an inclusive civil date at one known-at frontier (Doctrine 8).
    pub fn open_items_as_of(
        &self,
        capability: &fa_policy::Capability,
        account: Option<VId>,
        effective_through: DateDay,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::OpenItemSnapshot> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_as_of(effective_through, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(with_store!(&self.store, core => core.open_items_as_of(
            &scope.purposes, account, effective_through, Some(seq)
        ))?))
    }

    /// Group historical open amounts into explicit age bands by effective date
    /// (Doctrine 8).
    pub fn effective_date_aging(
        &self,
        capability: &fa_policy::Capability,
        account: Option<VId>,
        effective_through: DateDay,
        known_at: Option<CommitSeq>,
        buckets: &crate::AgingBuckets,
    ) -> Outcome<crate::EffectiveDateAging> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_as_of(effective_through, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(
            with_store!(&self.store, core => core.effective_date_aging(
                &scope.purposes, account, effective_through, Some(seq), buckets
            ))?,
        ))
    }

    /// Group historical open amounts by days past their journaled due dates
    /// ([`AsyncBook::due_date_aging`](crate::AsyncBook::due_date_aging), Doctrine 8).
    pub fn due_date_aging(
        &self,
        capability: &fa_policy::Capability,
        account: Option<VId>,
        effective_through: DateDay,
        known_at: Option<CommitSeq>,
        buckets: &crate::AgingBuckets,
    ) -> Outcome<crate::DueDateAging> {
        let scope = match self.read_scope(capability.holder(), capability)? {
            Ok(scope) => scope,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = match scope.admit_as_of(effective_through, known_at)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(with_store!(&self.store, core => core.due_date_aging(
            &scope.purposes, account, effective_through, Some(seq), buckets
        ))?))
    }

    /// Certify contractual due-date aging under current read+produce authority.
    pub fn certify_due_date_aging(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::AgingRequest,
    ) -> Outcome<crate::CertifiedDueDateAging> {
        with_store!(&self.store, core => core.certify_due_date_aging(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Age a retained OpenItems prefix using only its journaled maturity terms.
    pub fn certify_due_date_aging_from_source(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        source: &crate::ReportCertificate,
        effective_through: DateDay,
        buckets: &crate::AgingBuckets,
    ) -> Outcome<crate::CertifiedDueDateAging> {
        with_store!(&self.store, core => core.certify_due_date_aging_from_source(
            &self.purposes(), principal, capability, source, effective_through, buckets
        ))
    }

    /// Replay every installment and unscheduled item at the retained prefix.
    pub fn replay_due_date_aging(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::DueDateAgingCertificate,
    ) -> Outcome<crate::DueDateAging> {
        with_store!(&self.store, core => core.replay_due_date_aging(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Replay due-date aging against an independently selected fixed question.
    pub fn replay_due_date_aging_for(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::DueDateAgingCertificate,
        expected: &crate::AgingRequest,
    ) -> Outcome<crate::DueDateAging> {
        with_store!(&self.store, core => core.replay_due_date_aging_for(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Certify a complete native-cost lot schedule at one retained prefix.
    /// The initial certified profile admits one quantity/cost pair per acquisition.
    pub fn certify_lots(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::LotsRequest,
    ) -> Outcome<crate::CertifiedLots> {
        with_store!(&self.store, core => core.certify_lots(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify from an exact retained OpenItems source without advancing its prefix.
    pub fn certify_lots_from_source(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        source: &crate::ReportCertificate,
        effective_through: Option<DateDay>,
    ) -> Outcome<crate::CertifiedLots> {
        with_store!(&self.store, core => core.certify_lots_from_source(
            &self.purposes(), principal, capability, source, effective_through
        ))
    }

    /// Replay a certified lot schedule against the book's historical base unit.
    pub fn replay_lots(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::LotsCertificate,
    ) -> Outcome<crate::LotsReport> {
        with_store!(&self.store, core => core.replay_lots(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Replay against a recipient-selected account, fixed prefix and civil cutoff.
    pub fn replay_lots_for(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::LotsCertificate,
        expected: &crate::LotsRequest,
    ) -> Outcome<crate::LotsReport> {
        with_store!(&self.store, core => core.replay_lots_for(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Certify one explicit effective-date aging request under current read+produce authority.
    pub fn certify_effective_date_aging(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::AgingRequest,
    ) -> Outcome<crate::CertifiedAging> {
        with_store!(&self.store, core => core.certify_effective_date_aging(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Age a retained OpenItems certificate at its own prefix, keeping it as the source.
    pub fn certify_effective_date_aging_from_source(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        source: &crate::ReportCertificate,
        effective_through: DateDay,
        buckets: &crate::AgingBuckets,
    ) -> Outcome<crate::CertifiedAging> {
        with_store!(&self.store, core => core.certify_effective_date_aging_from_source(
            &self.purposes(), principal, capability, source, effective_through, buckets
        ))
    }

    /// Replay a certified effective-date aging report under current read authority.
    pub fn replay_effective_date_aging(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::AgingCertificate,
    ) -> Outcome<crate::EffectiveDateAging> {
        with_store!(&self.store, core => core.replay_effective_date_aging(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Compare the historical open-item fold with the stock trial balance under current read authority.
    pub fn reconcile_effective_date_aging(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::AgingReconciliation> {
        with_store!(&self.store, core => core.reconcile_effective_date_aging(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify the exact aging/control comparison and retain both native source closures.
    pub fn certify_effective_date_aging_reconciliation(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::CertifiedAgingReconciliation> {
        with_store!(&self.store, core => core.certify_effective_date_aging_reconciliation(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify a reconciliation from retained aging and control certificates,
    /// reused byte-for-byte, against the recipient's fixed request.
    pub fn certify_effective_date_aging_reconciliation_from_sources(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        aging: &crate::AgingCertificate,
        control: &crate::ReportCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::CertifiedAgingReconciliation> {
        with_store!(&self.store, core => core.certify_effective_date_aging_reconciliation_from_sources(
            &self.purposes(), principal, capability, aging, control, expected
        ))
    }

    /// Replay an aging/control certificate against independently fixed recipient expectations.
    pub fn replay_effective_date_aging_reconciliation(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::AgingReconciliationCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::AgingReconciliation> {
        with_store!(&self.store, core => core.replay_effective_date_aging_reconciliation(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Reconcile contractual installments and explicit unscheduled amounts to
    /// the native stock balance at the identical recorded and civil cutoff.
    pub fn reconcile_due_date_aging(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::DueDateAgingReconciliation> {
        with_store!(&self.store, core => core.reconcile_due_date_aging(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify the complete due-date aging and stock comparison at one prefix.
    pub fn certify_due_date_aging_reconciliation(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::CertifiedDueDateAgingReconciliation> {
        with_store!(&self.store, core => core.certify_due_date_aging_reconciliation(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Reuse retained due-date aging and stock certificates byte-for-byte.
    pub fn certify_due_date_aging_reconciliation_from_sources(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        aging: &crate::DueDateAgingCertificate,
        control: &crate::ReportCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::CertifiedDueDateAgingReconciliation> {
        with_store!(&self.store, core => core.certify_due_date_aging_reconciliation_from_sources(
            &self.purposes(), principal, capability, aging, control, expected
        ))
    }

    /// Replay due-date reconciliation under current authority and an
    /// independently fixed recipient request.
    pub fn replay_due_date_aging_reconciliation(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::DueDateAgingReconciliationCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<crate::DueDateAgingReconciliation> {
        with_store!(&self.store, core => core.replay_due_date_aging_reconciliation(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Recipient-bound due-date aging and exact control tie-out as bounded JSONL.
    pub fn due_date_aging_reconciliation_jsonl(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::DueDateAgingReconciliationCertificate,
        expected: &crate::AgingReconciliationRequest,
    ) -> Outcome<String> {
        with_store!(&self.store, core => core.due_date_aging_reconciliation_jsonl(
            &self.purposes(), principal, capability, certificate, expected
        ))
    }

    /// Reconcile every selected posting leaf (or all of them) at ONE coordinate
    /// under current whole-book read authority; unselected leaves stay explicit.
    pub fn reconcile_aging_portfolio(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::aging::portfolio::AgingPortfolioRequest,
    ) -> Outcome<crate::aging::portfolio::AgingPortfolio> {
        with_store!(&self.store, core => core.reconcile_aging_portfolio(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify the whole portfolio from one shared aging/control source pair.
    pub fn certify_aging_portfolio(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::aging::portfolio::AgingPortfolioRequest,
    ) -> Outcome<crate::aging::portfolio::CertifiedAgingPortfolio> {
        with_store!(&self.store, core => core.certify_aging_portfolio(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify a portfolio from retained whole-book aging and control
    /// certificates, reused byte-for-byte, against the recipient's fixed request.
    pub fn certify_aging_portfolio_from_sources(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        aging: &crate::AgingCertificate,
        control: &crate::ReportCertificate,
        expected: &crate::aging::portfolio::AgingPortfolioRequest,
    ) -> Outcome<crate::aging::portfolio::CertifiedAgingPortfolio> {
        with_store!(&self.store, core => core.certify_aging_portfolio_from_sources(
            &self.purposes(), principal, capability, aging, control, expected
        ))
    }

    /// Replay any AsSupplied-supported report artifact under current authority.
    /// Families whose correctness depends on recipient-selected parameters
    /// (cash flow and aging reconciliation) intentionally refuse this shortcut.
    pub fn replay_report_artifact(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
        expected_digest: Option<&[u8; 32]>,
    ) -> Outcome<crate::ReplayedReportArtifact> {
        with_store!(&self.store, core => core.replay_report_artifact(
            &self.purposes(), principal, capability, bytes, expected_digest
        ))
    }

    /// Replay a report artifact with the recipient's independently retained
    /// scope/classification expectations. The artifact never supplies authority.
    pub fn replay_report_artifact_for(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
        expected_digest: Option<&[u8; 32]>,
        expected: crate::ReportArtifactExpectation<'_>,
    ) -> Outcome<crate::ReplayedReportArtifact> {
        with_store!(&self.store, core => core.replay_report_artifact_for(
            &self.purposes(), principal, capability, bytes, expected_digest, expected
        ))
    }

    /// Load native history only after the artifact's current scope is admitted,
    /// then replay its original coordinate and independently expected scope.
    pub fn replay_report_artifact_for_with_history(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        bytes: &[u8],
        expected_digest: Option<&[u8; 32]>,
        expected: crate::ReportArtifactExpectation<'_>,
    ) -> Outcome<crate::ReplayedReportArtifact> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.replay_report_artifact_for_with_history(
            &purposes, principal, capability, bytes, expected_digest, expected
        )))
    }

    /// Fold a summary trial balance by chart roots under current whole-book read authority.
    pub fn summary_trial_balance(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::SummaryRequest,
    ) -> Outcome<crate::SummaryTrialBalance> {
        with_store!(&self.store, core => core.summary_trial_balance(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify a summary trial balance under current read+produce authority.
    pub fn certify_summary_trial_balance(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::SummaryRequest,
    ) -> Outcome<crate::CertifiedSummaryTrialBalance> {
        with_store!(&self.store, core => core.certify_summary_trial_balance(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Replay historical summary membership and amounts under current read authority.
    pub fn replay_summary_trial_balance(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::SummaryCertificate,
    ) -> Outcome<crate::SummaryTrialBalance> {
        with_store!(&self.store, core => core.replay_summary_trial_balance(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Replay a summary certificate, then compare its selector at HEAD.
    pub fn summary_certificate_status(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::SummaryCertificate,
    ) -> Outcome<crate::SummaryCertificateStatus> {
        with_store!(&self.store, core => core.summary_certificate_status(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Read the same stock/activity statement at two fixed recorded frontiers.
    pub fn statement_diff(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::StatementDiffRequest,
    ) -> Outcome<crate::StatementDiff> {
        with_store!(&self.store, core => core.statement_diff(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Produce both native source certificates and the exact statement comparison bridge.
    pub fn certify_statement_diff(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::StatementDiffRequest,
    ) -> Outcome<crate::CertifiedStatementDiff> {
        with_store!(&self.store, core => core.certify_statement_diff(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Compare two recorded frontiers in the book's functional currency under
    /// current whole-book Read authority, hydrating complete retained history.
    pub fn functional_statement_diff(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::StatementDiffRequest,
    ) -> Outcome<crate::StatementDiff> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_statement_diff(
            &purposes, principal, capability, request,
        )))
    }

    /// Certify the functional comparison and both original statement closures
    /// under current whole-book Read and Produce authority.
    pub fn certify_functional_statement_diff(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::StatementDiffRequest,
    ) -> Outcome<crate::CertifiedStatementDiff> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_statement_diff(
            &purposes, principal, capability, request,
        )))
    }

    /// Replay a certified statement comparison under current read authority.
    pub fn replay_statement_diff(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::StatementDiffCertificate,
    ) -> Outcome<crate::StatementDiff> {
        with_store!(&self.store, core => core.replay_statement_diff(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Bridge two retained statement certificates under current read
    /// authority, replaying both in full; nothing is certified or written.
    pub fn diff_statement_certificates(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        before: &crate::ReportCertificate,
        after: &crate::ReportCertificate,
    ) -> Outcome<crate::StatementDiff> {
        with_store!(&self.store, core => core.diff_statement_certificates(
            &self.purposes(), principal, capability, before, after
        ))
    }

    /// Certify the bridge between two retained statement certificates, keeping
    /// both original sources rather than re-certifying their frontiers.
    pub fn compare_statement_certificates(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        before: &crate::ReportCertificate,
        after: &crate::ReportCertificate,
    ) -> Outcome<crate::CertifiedStatementDiff> {
        with_store!(&self.store, core => core.compare_statement_certificates(
            &self.purposes(), principal, capability, before, after
        ))
    }

    /// Trace one approved custom layout through every publication in the
    /// selected interval, preserving exact amounts beneath presentation.
    pub fn custom_statement_trace(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::CustomStatementTraceRequest,
    ) -> Outcome<crate::StatementTrace> {
        with_store!(&self.store, core => core.custom_statement_trace(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Retain the complete historical custom source chain and its attribution.
    pub fn certify_custom_statement_trace(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::CustomStatementTraceRequest,
    ) -> Outcome<crate::CertifiedStatementTrace> {
        with_store!(&self.store, core => core.certify_custom_statement_trace(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Trace a pinned custom layout using retained functional valuations.
    pub fn functional_custom_statement_trace(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::CustomStatementTraceRequest,
    ) -> Outcome<crate::StatementTrace> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_custom_statement_trace(
            &purposes, principal, capability, request,
        )))
    }

    /// Retain every original functional custom source, including its valuation
    /// evidence, activation and presentation, before returning any trace.
    pub fn certify_functional_custom_statement_trace(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::CustomStatementTraceRequest,
    ) -> Outcome<crate::CertifiedStatementTrace> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_custom_statement_trace(
            &purposes, principal, capability, request,
        )))
    }

    /// Reconcile a complete adjacent-publication trace to its net statement comparison.
    pub fn statement_trace(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::StatementTraceRequest,
    ) -> Outcome<crate::StatementTrace> {
        with_store!(&self.store, core => core.statement_trace(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Retain a source certificate for every adjacent frontier in a statement trace.
    pub fn certify_statement_trace(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::StatementTraceRequest,
    ) -> Outcome<crate::CertifiedStatementTrace> {
        with_store!(&self.store, core => core.certify_statement_trace(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Trace every publication in the book's functional currency using the
    /// retained historical valuations under current whole-book authority.
    pub fn functional_statement_trace(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::StatementTraceRequest,
    ) -> Outcome<crate::StatementTrace> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.functional_statement_trace(
            &purposes, principal, capability, request,
        )))
    }

    /// Retain every functional statement source in the selected interval,
    /// preparing complete valuation history before certifying any source.
    pub fn certify_functional_statement_trace(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::StatementTraceRequest,
    ) -> Outcome<crate::CertifiedStatementTrace> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_statement_trace(
            &purposes, principal, capability, request,
        )))
    }

    /// Replay a certified statement trace under current read authority.
    pub fn replay_statement_trace(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        certificate: &crate::StatementTraceCertificate,
    ) -> Outcome<crate::StatementTrace> {
        with_store!(&self.store, core => core.replay_statement_trace(
            &self.purposes(), principal, capability, certificate
        ))
    }

    /// Attribute a saved statement comparison to every intermediate
    /// publication, keeping its original endpoint certificates.
    pub fn certify_statement_trace_from_diff(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        comparison: &crate::StatementDiffCertificate,
        max_publications: usize,
    ) -> Outcome<crate::CertifiedStatementTrace> {
        with_store!(&self.store, core => core.certify_statement_trace_from_diff(
            &self.purposes(), principal, capability, comparison, max_publications
        ))
    }

    /// Add complete publication attribution to a saved functional comparison
    /// while preserving its original endpoint certificates byte-for-byte.
    pub fn certify_functional_statement_trace_from_diff(
        &mut self,
        principal: VId,
        capability: &fa_policy::Capability,
        comparison: &crate::StatementDiffCertificate,
        max_publications: usize,
    ) -> Outcome<crate::CertifiedStatementTrace> {
        let purposes = self.purposes();
        with_store!(&mut self.store, core => self.runtime.block_on(core.certify_functional_statement_trace_from_diff(
            &purposes, principal, capability, comparison, max_publications,
        )))
    }

    /// Read and classify native cash movements under current read authority.
    pub fn cash_flow(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
        definition: &crate::CashFlowDefinition,
    ) -> Outcome<crate::CashFlow> {
        with_store!(&self.store, core => core.cash_flow(
            &self.purposes(), principal, capability, request, definition
        ))
    }

    /// Certify classified cash movements under current read+produce authority.
    pub fn certify_cash_flow(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
        definition: &crate::CashFlowDefinition,
    ) -> Outcome<crate::CertifiedCashFlow> {
        with_store!(&self.store, core => core.certify_cash_flow(
            &self.purposes(), principal, capability, request, definition
        ))
    }

    /// Derive each cash leg's activity from an explicit reusable policy (account
    /// rules for non-cash counterparts, whole-leg overrides) at one native prefix.
    pub fn cash_flow_with_policy(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
        policy: &crate::cash_flow_policy::CashFlowPolicy,
    ) -> Outcome<crate::cash_flow_policy::PolicyCashFlow> {
        with_store!(&self.store, core => core.cash_flow_with_policy(
            &self.purposes(), principal, capability, request, policy
        ))
    }

    /// Certify a policy-derived cash flow through the original cash engine.
    pub fn certify_cash_flow_with_policy(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
        policy: &crate::cash_flow_policy::CashFlowPolicy,
    ) -> Outcome<crate::cash_flow_policy::CertifiedPolicyCashFlow> {
        with_store!(&self.store, core => core.certify_cash_flow_with_policy(
            &self.purposes(), principal, capability, request, policy
        ))
    }

    /// Partition original cash legs at one native coordinate using this book's
    /// existing runtime and query context. Each positive portion keeps its
    /// source leg's unit and direction; the portions must total that leg exactly.
    pub fn read_split_cash_flow(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
        definition: &crate::cash_flow_split::CashFlowSplitDefinition,
    ) -> Outcome<crate::cash_flow_split::SplitCashFlow> {
        with_store!(&self.store, core => core.split_cash_flow(
            &self.purposes(), principal, capability, request, definition
        ))
    }

    /// Certify exact original-leg portions under current read+produce authority,
    /// sharing the native producer and certificate with the async API.
    pub fn certify_cash_flow_split(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::RollForwardRequest,
        definition: &crate::cash_flow_split::CashFlowSplitDefinition,
    ) -> Outcome<crate::cash_flow_split::CertifiedSplitCashFlow> {
        with_store!(&self.store, core => core.certify_split_cash_flow(
            &self.purposes(), principal, capability, request, definition
        ))
    }

    /// Read an indirect earnings-to-cash workpaper at one native prefix under current read authority.
    pub fn indirect_cash_flow(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::IndirectCashFlowRequest,
    ) -> Outcome<crate::IndirectCashFlow> {
        with_store!(&self.store, core => core.indirect_cash_flow(
            &self.purposes(), principal, capability, request
        ))
    }

    /// Certify an indirect earnings-to-cash workpaper under current read+produce authority.
    pub fn certify_indirect_cash_flow(
        &self,
        principal: VId,
        capability: &fa_policy::Capability,
        request: &crate::IndirectCashFlowRequest,
    ) -> Outcome<crate::CertifiedIndirectCashFlow> {
        with_store!(&self.store, core => core.certify_indirect_cash_flow(
            &self.purposes(), principal, capability, request
        ))
    }
}
