//! Replay the issued statements selected by a completed, reviewed period close.

use fa_journal::close_run::{
    CloseRunView, StatementIssuanceCheckpoint, SupplementaryStatementFamily,
};
use fa_journal::{IssuedTo, KernelError, Refusal};
use fa_model::{CloseTaskBody, CloseTaskBodyAction, Writer, domain_digest};
use fa_policy::Capability;
use fgdb_types::CommitSeq;

use crate::{
    Book, BookError, CloseRunRehearsalCertificate, Outcome, ReportOutput, ReportSelection,
};

/// Replayed financial statement output bound inside a completed close package
/// (`fa-4o0.3`): native statements (balance sheet, income statement, custom
/// definitions), cash-flow statements (direct, policy, split, indirect), and
/// applicable equity roll-forward statements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompletedCloseReport {
    Native(ReportOutput),
    CashFlow(Box<crate::CashFlow>),
    PolicyCashFlow(Box<crate::cash_flow_policy::PolicyCashFlow>),
    SplitCashFlow(Box<crate::cash_flow_split::SplitCashFlow>),
    IndirectCashFlow(Box<crate::IndirectCashFlow>),
    EquityRollForward {
        report: Box<crate::EquityRollForwardReport>,
        legacy: bool,
    },
}

impl CompletedCloseReport {
    #[must_use]
    pub fn known_at(&self) -> CommitSeq {
        match self {
            Self::Native(report) => report.known_at(),
            Self::CashFlow(report) => report.source().known_at(),
            Self::PolicyCashFlow(report) => report.report().source().known_at(),
            Self::SplitCashFlow(report) => report.source().known_at(),
            Self::IndirectCashFlow(report) => report.cash().source().known_at(),
            Self::EquityRollForward { report, .. } => CommitSeq(report.statement.known_at),
        }
    }

    #[must_use]
    pub fn output_format(&self, selection: Option<&ReportSelection>) -> &'static str {
        match self {
            Self::Native(_) => selection.map_or("fa:statement:v1", ReportSelection::output_format),
            Self::CashFlow(_) => crate::CASH_FLOW_FORMAT,
            Self::PolicyCashFlow(_) => "fa:policy-cash-flow:v1",
            Self::SplitCashFlow(_) => crate::cash_flow_split::CASH_FLOW_SPLIT_FORMAT,
            Self::IndirectCashFlow(report) => report.format(),
            Self::EquityRollForward { legacy, .. } => {
                if *legacy {
                    "fa:equity-roll-forward-report:v1"
                } else {
                    crate::EQUITY_REPORT_FORMAT
                }
            }
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, BookError> {
        match self {
            Self::Native(report) => report
                .canonical_bytes()
                .map_err(|e| KernelError::from(e).into()),
            Self::CashFlow(report) => report
                .canonical_bytes()
                .map_err(|e| super::corrupt(&e.message)),
            Self::PolicyCashFlow(report) => report
                .canonical_bytes()
                .map_err(|e| super::corrupt(&e.message)),
            Self::SplitCashFlow(report) => report
                .canonical_bytes()
                .map_err(|e| super::corrupt(&e.message)),
            Self::IndirectCashFlow(report) => report
                .canonical_bytes()
                .map_err(|e| super::corrupt(&e.message)),
            Self::EquityRollForward { report, legacy } => report
                .canonical_bytes_for(*legacy)
                .map_err(|e| super::corrupt(&e.message)),
        }
    }
}

/// The statement computation replayed byte-for-byte against its issued certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedCloseStatement {
    pub checkpoint: StatementIssuanceCheckpoint,
    pub selection: Option<ReportSelection>,
    pub report: CompletedCloseReport,
    pub time_selection: Option<fa_journal::InstantSelection>,
    pub output_digest: [u8; 32],
}

impl CompletedCloseStatement {
    #[must_use]
    pub fn output_format(&self) -> &'static str {
        self.report.output_format(self.selection.as_ref())
    }
}

/// Native task and review receipts with the original issued statements,
/// replayed at the close's immutable terminal publication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedCloseStatements {
    pub run: CloseRunView,
    pub completed_at: CommitSeq,
    pub audience: IssuedTo,
    pub statements: Vec<CompletedCloseStatement>,
    pub digest: [u8; 32],
}

fn unavailable(message: impl Into<String>) -> Refusal {
    Refusal::new(
        fa_journal::refusal::code::PLAN_INVALIDATED,
        fa_journal::exit::CONFLICT,
        message,
        "plan §7.5 / §12.5 (replay issued statements and the reviewed close at its terminal transition)",
        "select a completed statement-package close or lock, its original audience and its expected commitment",
    )
}

fn terminal_prefix(run: &CloseRunView) -> Result<CommitSeq, Refusal> {
    if !run.complete
        || run.reviews.is_empty()
        || run.tasks.len() != run.body.tasks.len()
        || run
            .tasks
            .iter()
            .any(|task| task.rehearsal.is_none() || task.completion.is_none())
    {
        return Err(unavailable(
            "the statement close lacks a reviewed completion for every task",
        ));
    }
    let mut members = Vec::new();
    let mut terminal = None;
    for task in &run.body.tasks {
        match &task.action {
            CloseTaskBodyAction::RequireCurrentStatementIssuance { .. }
                if task.depends_on.is_empty() =>
            {
                members.push(&task.id);
            }
            CloseTaskBodyAction::PeriodTransition { to: 3 | 4 } if task.id == "finish" => {
                terminal = Some(task);
            }
            _ => {
                return Err(unavailable(
                    "the selected graph is not a statement package ending in a close or lock",
                ));
            }
        }
    }
    let terminal =
        terminal.ok_or_else(|| unavailable("the package has no terminal close or lock"))?;
    if !members.iter().any(|id| id.as_str() == "balance-sheet")
        || !members.iter().any(|id| id.as_str() == "income-statement")
        || !terminal.depends_on.iter().eq(members)
    {
        return Err(unavailable(
            "the terminal transition must depend on both core statements and every selected layout",
        ));
    }
    run.tasks
        .iter()
        .find(|task| task.id == terminal.id)
        .and_then(|task| task.completion.as_ref())
        .map(|receipt| receipt.recorded_at)
        .ok_or_else(|| unavailable("the terminal receipt is missing"))
}

fn commitment(
    run: &CloseRunView,
    at: CommitSeq,
    audience: IssuedTo,
    statements: &[CompletedCloseStatement],
) -> Result<[u8; 32], BookError> {
    let mut w = Writer::new();
    w.fixed(&run.body.digest().map_err(KernelError::from)?)
        .u128(run.vid.0)
        .u64(run.opened_at.0)
        .u64(at.0)
        .u8(audience.tag())
        .list(&run.reviews, |w, review| {
            w.u128(review.record.0)
                .fixed(&review.certificate)
                .u64(review.recorded_at.0)
                .u128(review.principal.0);
        })
        .list(&run.tasks, |w, task| {
            w.str(&task.id)
                .u128(task.vid.0)
                .opt(task.rehearsal.as_ref(), |w, digest| {
                    w.fixed(digest);
                })
                .opt(task.completion.as_ref(), |w, receipt| {
                    w.u128(receipt.record.0)
                        .u128(receipt.effect.0)
                        .u64(receipt.recorded_at.0)
                        .u128(receipt.principal.0);
                });
        });
    // The graph fixes member count and canonical task order.
    for member in statements {
        let record = member.checkpoint.issuance();
        w.bytes(&record.issuance.canonical_bytes()?)
            .u128(record.vid.0)
            .u128(record.control_entry.0)
            .u64(record.recorded_at.0)
            .u128(record.principal.0)
            .fixed(member.checkpoint.source_digest())
            .fixed(&member.output_digest);
    }
    Ok(domain_digest(
        b"fa:completed-close-statements:v1",
        &[&w.finish().map_err(KernelError::from)?],
    ))
}

impl Book {
    fn replay_statement_package_reviews(
        &mut self,
        run: &CloseRunView,
        capability: &Capability,
    ) -> Outcome<()> {
        let principal = capability.holder();
        for review in &run.reviews {
            let artifact =
                match self.read_report_artifact(principal, capability, &review.certificate)? {
                    Ok(artifact) => artifact,
                    Err(refusal) => return Ok(Err(refusal)),
                };
            let certificate = match artifact
                .canonical_bytes()
                .and_then(|bytes| CloseRunRehearsalCertificate::decode(&bytes))
            {
                Ok(certificate) => certificate,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if certificate.digest() != &review.certificate
                || certificate.body() != &run.body
                || certificate.run() != run.vid
            {
                return Ok(Err(unavailable(
                    "a selected review belongs to a different close",
                )));
            }
            if let Err(refusal) =
                self.replay_close_run_rehearsal(principal, capability, &certificate)?
            {
                return Ok(Err(refusal));
            }
        }
        Ok(Ok(()))
    }

    /// Verify the graph, terminal receipt, all selected combined reviews and
    /// each approved issuance at the terminal prefix. Later activity is outside
    /// the historical package. Supply an independently retained commitment when
    /// verifying a previously delivered package.
    pub fn completed_close_statements(
        &mut self,
        name: &str,
        audience: IssuedTo,
        expected: Option<&[u8; 32]>,
        capability: &Capability,
    ) -> Outcome<CompletedCloseStatements> {
        let run = match self.close_run_status(name, capability)? {
            Ok(Some(run)) => run,
            Ok(None) => {
                return Ok(Err(unavailable(
                    "the selected statement close does not exist",
                )));
            }
            Err(refusal) => return Ok(Err(refusal)),
        };
        let at = match terminal_prefix(&run) {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = self.replay_statement_package_reviews(&run, capability)? {
            return Ok(Err(refusal));
        }
        let mut statements = Vec::new();
        let mut columns = None;
        for (task, status) in run.body.tasks.iter().zip(&run.tasks) {
            let CloseTaskBodyAction::RequireCurrentStatementIssuance { ordinal } = task.action
            else {
                continue;
            };
            let member = match self.replay_statement_issuance_checkpoint(
                &run.body.period,
                ordinal,
                Some(at),
                capability,
            )? {
                Ok(member) => member,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let record = member.checkpoint.issuance();
            if status.id != task.id
                || !status.completion.as_ref().is_some_and(|receipt| {
                    receipt.effect == record.control_entry && receipt.recorded_at < at
                })
            {
                return Ok(Err(unavailable(
                    "the task receipt names a different issuance or terminal sequence",
                )));
            }
            if record.issuance.issued_to != audience || record.recorded_at >= run.opened_at {
                return Ok(Err(unavailable(
                    "an issuance has a different audience or was published after the close opened",
                )));
            }
            if !selected_definition(
                task,
                member.selection.as_ref(),
                &member.report,
                &record.issuance,
            )? {
                return Ok(Err(unavailable(
                    "an issuance does not certify the selected statement definition",
                )));
            }
            if let Some(selection) = member.selection.as_ref() {
                let metadata = selection
                    .statement_metadata()
                    .map_err(KernelError::from)?
                    .ok_or_else(|| {
                        super::corrupt("replayed issuance has no statement selection")
                    })?;
                let basis = (metadata.functional, metadata.comparative.to_vec());
                if metadata.periods != std::slice::from_ref(&run.body.period)
                    || columns.as_ref().is_some_and(|previous| previous != &basis)
                {
                    return Ok(Err(unavailable(
                        "issued statements have incompatible primary periods, comparative columns or valuation bases",
                    )));
                }
                columns = Some(basis);
            }
            statements.push(member);
        }
        let digest = commitment(&run, at, audience, &statements)?;
        if expected.is_some_and(|selected| *selected != digest) {
            return Ok(Err(unavailable(
                "the completed statement package differs from the expected commitment",
            )));
        }
        Ok(Ok(CompletedCloseStatements {
            run,
            completed_at: at,
            audience,
            statements,
            digest,
        }))
    }
}

fn selected_definition(
    task: &CloseTaskBody,
    selection: Option<&ReportSelection>,
    report: &CompletedCloseReport,
    issuance: &fa_journal::StatementIssuance,
) -> Result<bool, BookError> {
    match (task.id.as_str(), selection, report) {
        (
            "balance-sheet" | "income-statement",
            Some(ReportSelection::Statement(_) | ReportSelection::FunctionalStatement(_)),
            CompletedCloseReport::Native(_),
        ) => {
            let embedded = crate::StatementDefinition::embedded(&task.id)
                .map_err(|e| super::corrupt(&e.to_string()))?;
            let digest = embedded
                .digest()
                .map_err(|e| super::corrupt(&e.to_string()))?;
            Ok(issuance.definition_digest == digest)
        }
        (_, Some(ReportSelection::CustomStatement(_)), CompletedCloseReport::Native(_)) => {
            Ok(task.id.strip_prefix("definition:") == Some(issuance.definition_name.as_str()))
        }
        (
            "cash-flow",
            None,
            CompletedCloseReport::CashFlow(_)
            | CompletedCloseReport::PolicyCashFlow(_)
            | CompletedCloseReport::SplitCashFlow(_)
            | CompletedCloseReport::IndirectCashFlow(_),
        ) => Ok(
            SupplementaryStatementFamily::from_definition_name(&issuance.definition_name)
                .is_some_and(SupplementaryStatementFamily::is_cash_flow),
        ),
        ("equity-roll-forward", None, CompletedCloseReport::EquityRollForward { .. }) => {
            Ok(issuance.definition_name
                == SupplementaryStatementFamily::EquityRollForward.definition_name())
        }
        _ => Ok(false),
    }
}
