//! Reviewed close execution over immutable draft rehearsals (plan §7.5).
//!
//! A run binds its complete dependency graph and each draft's retained review.
//! The journal executes a ready task and records completion in one transaction.
//! The review is evidence of the selected effects; execution still requires
//! current authority, original planner authority and the native posting laws.

mod statement_package;

pub use statement_package::{
    CompletedCloseReport, CompletedCloseStatement, CompletedCloseStatements,
};

/// Whether a statement-package close binds an issued Statement of Changes in
/// Equity (`fa-4o0.3`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EquityRollForwardInclusion {
    /// Core 2-statement (or custom-layout) package; no equity roll-forward task.
    #[default]
    Exclude,
    /// Bind an issued `equity-roll-forward` whenever the chart at the opening
    /// prefix has leaf Equity accounts with equity or nominal activity (or an
    /// equity roll-forward was already issued for this period and audience).
    IfApplicable,
    /// Always require an issued `equity-roll-forward` for this period and audience.
    Require,
}

/// Statement families included in a close statement package (`fa-4o0.3`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatementPackageOptions {
    pub include_active_definitions: bool,
    pub include_cash_flow: bool,
    pub include_equity_roll_forward: EquityRollForwardInclusion,
}

impl StatementPackageOptions {
    /// Complete close statement package: balance sheet, income statement, cash
    /// flow, applicable equity roll-forward, and any active approved company
    /// statement definitions.
    #[must_use]
    pub const fn complete() -> Self {
        Self {
            include_active_definitions: true,
            include_cash_flow: true,
            include_equity_roll_forward: EquityRollForwardInclusion::IfApplicable,
        }
    }
}

use fa_journal::close_run::{CloseRunView, CloseTaskRecorded, CloseTaskReview};
use fa_journal::{DueReversal, Refusal, ReversalStatus, TransitionPlan};
use fa_model::{ApprovalRef, CloseTaskBodyAction};
use fa_policy::{Capability, Intent, Op, Reach};
use fa_time::PeriodTransition;
use fgdb_types::CommitSeq;

use crate::{
    Book, BookError, CloseRunRehearsal, CloseRunRehearsalCertificate, CloseTaskRehearsalOutcome,
    Outcome,
};

/// The independently selected evidence or period action for a close task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReviewedCloseAction {
    /// Full digest of a retained DraftDiffCertificate, as returned by
    /// `close dry-run --certify`. Its source and output are replayed before
    /// the run is created; an arbitrary digest is never a completed review.
    DraftCertificate([u8; 32]),
    /// A native period transition. Execution consumes a separately reviewed
    /// TransitionPlan and its required independent approvals.
    PeriodTransition(PeriodTransition),
    /// Authenticate the latest intrinsic Closing and the absence of any
    /// native or functional residual, then bind the fiscal-year source basis.
    /// Every monetary task must precede this check; the terminal transition
    /// refuses if relevant accounting activity later changes that basis.
    VerifyYearEndClose { fiscal_year: i32 },
    /// Require this exact retained statement's authenticated reconciliation
    /// through the close period's last day. Cash contributions and match
    /// history must still agree, including changes whose net balance is zero.
    VerifyBankReconciliation { manifest_oid: fa_model::Oid },
    /// Prove complete coverage of every registered BankAccount instrument.
    /// The selected native manifests must cover their distinct account/unit
    /// scopes one-to-one; an empty list proves an authenticated empty inventory.
    VerifyBankInstrumentCoverage { manifest_oids: Vec<fa_model::Oid> },
    /// Require a real retained issuance for this period whose accounting
    /// source has not changed. The facade also replays its complete report;
    /// the native prerequisite authenticates issuance and source currentness.
    RequireCurrentStatementIssuance { ordinal: u32 },
    /// Post the complete set of approved, unminted occurrences due through
    /// the close period, selected at this retained journal prefix.
    PostRecurring { source_known_at: CommitSeq },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewedCloseTask {
    pub id: String,
    pub depends_on: Vec<String>,
    pub action: ReviewedCloseAction,
}

/// Input for the graph's one terminal period task. The task ID is explicit:
/// a plan or its approvals can never be applied to a different ready task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloseRunTransition {
    /// Prepare a fresh native proposal only after its dependencies complete.
    /// The returned plan still needs independent review and any approvals
    /// required by the native period law before a subsequent invocation.
    Review {
        task: String,
        reason_code: u16,
        idempotency_key: Vec<u8>,
    },
    /// Execute this exact previously reviewed proposal. No approval is
    /// created, inferred from the close review, or transferred between tasks.
    Reviewed {
        task: String,
        plan: Box<TransitionPlan>,
        approvals: Vec<ApprovalRef>,
    },
}

impl CloseRunTransition {
    fn task(&self) -> &str {
        match self {
            Self::Review { task, .. } | Self::Reviewed { task, .. } => task,
        }
    }
}

/// Why a close invocation stopped with tasks still incomplete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloseRunStop {
    /// The caller supplied neither an explicit review request nor a reviewed
    /// plan for the now-ready period task. No reason or key is invented.
    TransitionRequired { task: String, to: PeriodTransition },
    /// A fresh native proposal, prepared after the preceding tasks' effects.
    /// Its digest is the value independent approvers must bind.
    TransitionReview {
        task: String,
        plan: Box<TransitionPlan>,
        proposal_digest: [u8; 32],
    },
    /// This task published nothing. Earlier `completed` receipts remain
    /// durable; inspect the refusal, correct its cause, and resume the run.
    Refused { task: String, refusal: Refusal },
}

/// Durable progress from one invocation of [`Book::execute_close_run`].
///
/// A run is deliberately task-atomic, not one transaction spanning its graph.
/// `completed` contains only new effects from this invocation. Tasks already
/// complete on entry remain visible in `run` and are never executed again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseRunExecution {
    pub run: CloseRunView,
    pub completed: Vec<CloseTaskRecorded>,
    pub stop: Option<CloseRunStop>,
}

fn invalid(message: impl Into<String>) -> Refusal {
    Refusal::new(
        fa_journal::refusal::code::STRUCTURE,
        fa_journal::exit::USAGE,
        message,
        "plan §7.5 (resumable execution of immutable reviewed close tasks)",
        "inspect close status; supply a task-specific review request or its unchanged native plan and independent approvals",
    )
}

/// This module's own refusal (`refusal_catalog.toml`).
pub mod code {
    /// A soft close or close would leave scheduled reversals out of the
    /// period: the journal does not hold them, and nobody accepted that.
    pub const REVERSAL_UNRECORDED: &str = "FA-REF-216";
}

/// Names one exact set of scheduled reversals inside a transition's sealed
/// description, so a plan accepts the reversals its reader saw and no others.
fn reversal_set(left_out: &[DueReversal]) -> String {
    let mut targets: Vec<[u8; 16]> = left_out
        .iter()
        .map(|due| due.schedule.target.vid.0.to_be_bytes())
        .collect();
    targets.sort_unstable();
    let digest = fa_model::domain_digest(b"fa:reversals-left-out:v1", &[&targets.concat()]);
    digest
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            use core::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

/// Why a scheduled reversal has not happened, in a few words.
#[must_use]
pub fn reversal_reason(status: &ReversalStatus) -> String {
    match status {
        ReversalStatus::Due => "due, not swept".into(),
        ReversalStatus::Waiting { period } => format!("waiting for {period} to open"),
        ReversalStatus::WaitingForClock { reason } => format!("waiting: {}", reason.code()),
        ReversalStatus::Blocked { row, .. } => format!("blocked: {row}"),
        ReversalStatus::Undone { standing } => format!(
            "reversed by hand, and that was undone: {:032x} stands in its place",
            standing.0
        ),
    }
}

/// Whether `capability` may be told which accruals a close leaves out. The
/// authority to close a period does not by itself read the book, and a
/// confined reader sees its own part through `fa schedule list`.
#[must_use]
pub fn may_name_reversals(capability: &Capability) -> bool {
    capability.holds(fa_policy::Op::Read) && !capability.is_scoped()
}

/// Where a close over missing reversals was refused, which decides how a
/// person accepts them.
enum Closing<'a> {
    Direct,
    /// By a plan that does not accept these reversals.
    Planned,
    /// By a whole close run, whose tasks are accepted one at a time.
    Run {
        name: &'a str,
        task: &'a str,
    },
}

fn reversals_unrecorded(
    period: &str,
    left_out: &[DueReversal],
    closing: &Closing<'_>,
    capability: &Capability,
) -> Refusal {
    const NAMED: usize = 3;
    let mut named = left_out
        .iter()
        .take(NAMED)
        .map(|due| {
            format!(
                "{:032x} on {} ({})",
                due.schedule.target.vid.0,
                due.schedule.reverse_on,
                reversal_reason(&due.status)
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    if left_out.len() > NAMED {
        named.push_str(&format!("; and {} more", left_out.len() - NAMED));
    }
    let by_hand = left_out.iter().any(|due| {
        matches!(
            due.status,
            ReversalStatus::Blocked { .. } | ReversalStatus::Undone { .. }
        )
    });
    let mut fix = String::from(
        "run fa sweep now, which records the clock and mints every reversal whose date has come (fa schedule list shows each one)",
    );
    if by_hand {
        fix.push_str(
            "; reverse by hand each one that fa schedule list shows as blocked, with the command it gives",
        );
    }
    match closing {
        Closing::Direct => fix.push_str(
            "; then close again, or add --accept-waiting <reason> to close without them and record why",
        ),
        Closing::Planned => fix.push_str(
            "; then plan the close again, or plan it with --accept-waiting <reason> to close without them",
        ),
        Closing::Run { name, task } => fix.push_str(&format!(
            "; then run the close again, or plan task {task} of run {name} by itself with fa close step --run <name> --task <task> --dry-run --key <key> --reason <reason> --accept-waiting <why> to close without them"
        )),
    }
    Refusal::new(
        code::REVERSAL_UNRECORDED,
        fa_journal::exit::REFUSAL,
        format!(
            "{period} is not ready to close: {} scheduled reversal(s) dated in it are not in the journal{}{}",
            left_out.len(),
            if matches!(closing, Closing::Planned) {
                ", and this plan was not made with them accepted"
            } else {
                ""
            },
            if may_name_reversals(capability) {
                format!(": {named}")
            } else {
                String::new()
            }
        ),
        "plan §7.6 (a scheduled reversal belongs to the period of its date); fa-r8zg.33",
        fix,
    )
}

const REVIEW_FIX: &str = "review the current result with `fa close dry-run --run <name> --certify --json`, then execute with `fa close run --run <name> --rehearsal C:<full-digest> --yes` and any required native transition plan and approvals";

fn review_invalidated(name: &str, message: &str) -> Refusal {
    Refusal::new(
        fa_journal::refusal::code::PLAN_INVALIDATED,
        fa_journal::exit::CONFLICT,
        message,
        "plan §7.5 (execute the same reviewed combined close)",
        REVIEW_FIX,
    )
    .at("run", name)
}

/// Retaining a certificate or an approval advances the source prefix without
/// changing the reviewed accounting work. Only those source/scratch coordinates
/// may differ: task order, native identities, completed receipts, every posted
/// and pending row, and completion/transition states remain exact.
pub(crate) fn same_reviewed_rehearsal(
    reviewed: &CloseRunRehearsal,
    mut current: CloseRunRehearsal,
) -> bool {
    if current.seq_map_digest.is_some() != reviewed.seq_map_digest.is_some() {
        return false;
    }
    current.source_known_at = reviewed.source_known_at;
    current.seq_map_digest = reviewed.seq_map_digest;
    current.rehearsal_known_at = reviewed.rehearsal_known_at;
    for (current, reviewed) in current.statements.iter_mut().zip(&reviewed.statements) {
        // The exact selection, statement definition, columns, line amounts and
        // account mappings remain equal. Retained review/approval controls may
        // advance the recorded coordinate without changing those native folds.
        current.before.known_at = reviewed.before.known_at;
        current.after.known_at = reviewed.after.known_at;
    }
    for (current, reviewed) in current
        .financial_statements
        .iter_mut()
        .zip(&reviewed.financial_statements)
    {
        current.normalize_known_at(reviewed);
    }
    for (current, reviewed) in current.tasks.iter_mut().zip(&reviewed.tasks) {
        if let (
            CloseTaskRehearsalOutcome::CurrentStatementIssuance { checked_at, .. },
            CloseTaskRehearsalOutcome::CurrentStatementIssuance {
                checked_at: reviewed_at,
                ..
            },
        ) = (&mut current.outcome, &reviewed.outcome)
        {
            // The immutable issuance, certificate and exact source remain
            // equal. Harmless retained reviews/approvals may advance the head.
            *checked_at = *reviewed_at;
        }
        if let (
            CloseTaskRehearsalOutcome::Rehearsed { recorded_at, .. },
            CloseTaskRehearsalOutcome::Rehearsed {
                recorded_at: reviewed_at,
                ..
            },
        ) = (&mut current.outcome, &reviewed.outcome)
        {
            *recorded_at = *reviewed_at;
        }
        if let (
            CloseTaskRehearsalOutcome::VerifiedYearEndClose {
                verified_at,
                source_digest,
                review_basis,
                ..
            },
            CloseTaskRehearsalOutcome::VerifiedYearEndClose {
                verified_at: reviewed_at,
                source_digest: reviewed_digest,
                review_basis: reviewed_basis,
                ..
            },
        ) = (&mut current.outcome, &reviewed.outcome)
        {
            if *review_basis != *reviewed_basis {
                return false;
            }
            *verified_at = *reviewed_at;
            // The exact hash includes hypothetical publication sequences,
            // which shift with the scratch prefix. The separate verified
            // review basis still binds every ordered monetary identity and
            // content, routes, chart, currency and period state across FY.
            *source_digest = *reviewed_digest;
        }
        if let (
            CloseTaskRehearsalOutcome::VerifiedBankReconciliation { verified_at, .. },
            CloseTaskRehearsalOutcome::VerifiedBankReconciliation {
                verified_at: reviewed_at,
                ..
            },
        ) = (&mut current.outcome, &reviewed.outcome)
        {
            // The checkpoint independently binds the original attestation,
            // manifest, period and exact cash/match contribution set. Only
            // unrelated publications may advance this observation prefix.
            *verified_at = *reviewed_at;
        }
        if let (
            CloseTaskRehearsalOutcome::VerifiedBankInstrumentCoverage { verified_at, .. },
            CloseTaskRehearsalOutcome::VerifiedBankInstrumentCoverage {
                verified_at: reviewed_at,
                ..
            },
        ) = (&mut current.outcome, &reviewed.outcome)
        {
            // Inventory and every exact statement/attestation binding remain
            // equal. Only an unrelated publication may shift the read prefix.
            *verified_at = *reviewed_at;
        }
    }
    current == *reviewed
}

fn corrupt(message: &str) -> BookError {
    fa_journal::KernelError::Corrupt(message.into()).into()
}

fn admit_execution(book: &Book, capability: &Capability) -> Outcome<()> {
    let admission = fa_policy::admit_read(capability, capability.holder(), book.context().book_id)
        .and_then(|()| fa_policy::reach(capability, &Reach::whole_book(true), None))
        .and_then(|()| {
            fa_policy::admit(
                capability,
                &Intent {
                    principal: capability.holder(),
                    trunk: true,
                    op: Op::Close,
                    book: book.context().book_id,
                    legs: &[],
                },
            )
        });
    if let Err(denial) = admission {
        return Ok(Err(fa_journal::policy::refusal(&denial)));
    }
    book.admit_current(capability)
}

fn transition(to: u8) -> Result<PeriodTransition, BookError> {
    match to {
        2 => Ok(PeriodTransition::SoftClose),
        3 => Ok(PeriodTransition::Close),
        4 => Ok(PeriodTransition::Lock),
        _ => Err(corrupt(
            "a recorded close task has an invalid period target",
        )),
    }
}

/// Validate optional input before the first task can publish. Native
/// execution still authenticates the plan, approval objects, current period
/// and current authority again at its own transaction boundary.
fn validate_transition(
    book: &Book,
    run: &CloseRunView,
    capability: &Capability,
    input: &CloseRunTransition,
) -> Outcome<()> {
    let Some(task) = run.body.tasks.iter().find(|task| task.id == input.task()) else {
        return Ok(Err(invalid(
            "the transition input names no task in this run",
        )));
    };
    let CloseTaskBodyAction::PeriodTransition { to } = task.action else {
        return Ok(Err(invalid(
            "the transition input must name the run's terminal period task",
        )));
    };
    let target = transition(to)?;
    match input {
        CloseRunTransition::Review {
            reason_code,
            idempotency_key,
            ..
        } => {
            if run
                .tasks
                .iter()
                .any(|task| task.id == input.task() && task.completion.is_some())
            {
                return Ok(Err(invalid(
                    "a completed period task cannot prepare a new transition review",
                )));
            }
            if idempotency_key.is_empty()
                || idempotency_key.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES
            {
                return Ok(Err(invalid(format!(
                    "the transition review key must contain 1..={} bytes",
                    fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES,
                ))));
            }
            let scope = fa_journal::period::reason_scope(target);
            let reasons = fa_registry::reason_codes::ReasonCodes::embedded()
                .map_err(|error| corrupt(&error.to_string()))?;
            if reasons.get(scope, *reason_code).is_none() {
                return Ok(Err(Refusal::new(
                    fa_journal::refusal::code::PERIOD_REASON,
                    fa_journal::exit::REFUSAL,
                    format!("unregistered {scope} reason {reason_code}"),
                    "plan §7.3 (registered period-control reasons)",
                    reasons.listing(scope),
                )));
            }
        }
        CloseRunTransition::Reviewed {
            plan, approvals, ..
        } => {
            if plan.book_id != run.body.book_id
                || plan.period_code != run.body.period
                || plan.to.tag() != to
                || !plan.is_for(target)
                || plan.principal_ref != capability.holder()
            {
                return Ok(Err(invalid(
                    "the reviewed transition plan does not select this task, book, period and executor",
                )));
            }
            let digest = match book.plan_digest(plan)? {
                Ok(digest) => digest,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if approvals.len() > fa_model::limits::MAX_APPROVALS
                || approvals
                    .iter()
                    .any(|approval| approval.approved_digest != digest)
            {
                return Ok(Err(invalid(
                    "transition approvals must form a bounded list binding the exact reviewed proposal",
                )));
            }
        }
    }
    Ok(Ok(()))
}

impl Book {
    /// Judge a soft close or close of `period` against the scheduled
    /// reversals it would leave out (`fa-r8zg.33`). With none, `None`. With
    /// some, the close is refused, unless `accept` says why it goes ahead:
    /// then the sentence returned belongs in the transition's description
    /// ([`Book::transition_period_noted`], [`Book::plan_transition_noted`]),
    /// where the journal keeps it.
    pub fn admit_close_over_reversals(
        &self,
        period: &str,
        transition: PeriodTransition,
        capability: &Capability,
        accept: Option<&str>,
    ) -> Outcome<Option<String>> {
        let left_out = match self.reversals_left_out(period, transition, capability)? {
            Ok(left_out) => left_out,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if left_out.is_empty() {
            return Ok(Ok(None));
        }
        Ok(match accept {
            Some(reason) => Ok(Some(format!(
                "{} scheduled reversal(s) of this period left out (set {}): {reason}",
                left_out.len(),
                reversal_set(&left_out)
            ))),
            None => Err(reversals_unrecorded(
                period,
                &left_out,
                &Closing::Direct,
                capability,
            )),
        })
    }

    /// The same judgement for a transition planned earlier: the plan's sealed
    /// description must accept exactly the reversals left out now. One that
    /// began to wait after the plan was made was in front of no approver.
    pub fn admit_planned_close(
        &self,
        plan: &TransitionPlan,
        transition: PeriodTransition,
        capability: &Capability,
    ) -> Outcome<()> {
        let left_out = match self.reversals_left_out(&plan.period_code, transition, capability)? {
            Ok(left_out) => left_out,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if left_out.is_empty() {
            return Ok(Ok(()));
        }
        let accepted = plan
            .description
            .open(
                &self.context().seal_key,
                fa_model::limits::MAX_DESCRIPTION_BYTES,
            )
            .is_ok_and(|text| text.contains(&format!("(set {})", reversal_set(&left_out))));
        Ok(if accepted {
            Ok(())
        } else {
            Err(reversals_unrecorded(
                &plan.period_code,
                &left_out,
                &Closing::Planned,
                capability,
            ))
        })
    }

    /// Read the original retained bytes and reproduce their complete historical
    /// result. For new effects, also compare against the current native result.
    /// A container digest or certificate producer never grants execution rights.
    fn checked_close_review(
        &mut self,
        name: &str,
        capability: &Capability,
        rehearsal: &CloseRunRehearsalCertificate,
        require_current: bool,
    ) -> Outcome<CloseTaskReview> {
        if rehearsal.name() != name {
            return Ok(Err(Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::exit::USAGE,
                "the selected combined close rehearsal names a different run",
                "plan §7.5 (the selected certificate binds this close run)",
                REVIEW_FIX,
            )
            .at("run", name)));
        }
        let (reviewed, reviews) = match self.replay_close_run_rehearsal_with_reviews(
            capability.holder(),
            capability,
            rehearsal,
        )? {
            Ok(replayed) => replayed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if require_current {
            match self.close_rehearsal_is_current_with_reviews(
                capability.holder(),
                capability,
                rehearsal,
                &reviewed,
                Some(&reviews),
            )? {
                Ok(true) => {}
                Ok(false) => {
                    return Ok(Err(review_invalidated(
                        name,
                        "the current close baseline, period lifecycle, tasks or exact monetary result differ from the selected combined rehearsal",
                    )));
                }
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        let bytes = match rehearsal.canonical_bytes() {
            Ok(bytes) => bytes,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let retained =
            match self.read_report_artifact(capability.holder(), capability, rehearsal.digest())? {
                Ok(retained) => retained,
                Err(refusal) => return Ok(Err(refusal)),
            };
        let retained_bytes = match retained.canonical_bytes() {
            Ok(bytes) => bytes,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if retained.family() != crate::ReportArtifactFamily::CloseRunRehearsal
            || retained_bytes != bytes
        {
            return Ok(Err(review_invalidated(
                name,
                "the retained artifact differs from the selected complete close review",
            )));
        }
        let head = match self.head(capability)? {
            Ok(seq) => seq,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(CloseTaskReview::from_certificate(&bytes, head))
    }

    /// Execute one task under an explicitly selected retained combined review.
    /// New effects require a current complete rehearsal. A completed-task retry
    /// authenticates its original review and receipt without republishing them.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_reviewed_close_task(
        &mut self,
        name: &str,
        task: &str,
        capability: Capability,
        description: &str,
        rehearsal: &CloseRunRehearsalCertificate,
        transition_plan: Option<TransitionPlan>,
        approvals: Vec<ApprovalRef>,
    ) -> Outcome<CloseTaskRecorded> {
        if let Err(refusal) = admit_execution(self, &capability)? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) =
            self.admit_close_run_bank_sources(name, Some(task), None, &capability)?
        {
            return Ok(Err(refusal));
        }
        let view = match self.close_run_status(name, &capability)? {
            Ok(Some(view)) => view,
            Ok(None) => return Ok(Err(fa_journal::close_run::unknown_run(name))),
            Err(refusal) => return Ok(Err(refusal)),
        };
        let Some(selected) = view.tasks.iter().find(|selected| selected.id == task) else {
            return Ok(Err(invalid("the close task does not exist")));
        };
        if selected.completion.is_some() && selected.rehearsal != Some(*rehearsal.digest()) {
            return Ok(Err(review_invalidated(
                name,
                "a completed task retry must retain its original combined review",
            )));
        }
        let review = match self.checked_close_review(
            name,
            &capability,
            rehearsal,
            selected.completion.is_none(),
        )? {
            Ok(review) => review,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.execute_close_task_with_review(
            name,
            task,
            capability,
            description,
            transition_plan,
            approvals,
            Some(review),
        )
    }

    /// Resolve and replay each retained draft certificate before journaling
    /// an immutable run. This does not promote any draft or change a period.
    /// Dependencies are part of the definition and are validated by the
    /// kernel's graph checks; a later task cannot silently replace a review.
    pub fn start_close_run(
        &mut self,
        capability: Capability,
        name: &str,
        period: &str,
        tasks: Vec<ReviewedCloseTask>,
        description: &str,
    ) -> Outcome<CloseRunView> {
        self.start_reviewed_close_run(capability, name, period, tasks, description)
    }

    /// Open a period-close checklist for the balance sheet and income statement
    /// delivered to one audience. The two issuances must use the embedded
    /// definitions, the same valuation basis and the same reporting columns.
    /// Each generated task binds an immutable ordinal. Reopening the same
    /// name resolves the selection at its original opening, even if more
    /// statements have since been issued.
    pub fn start_statement_package_close(
        &mut self,
        capability: Capability,
        name: &str,
        period: &str,
        audience: fa_journal::IssuedTo,
        transition: PeriodTransition,
        description: &str,
    ) -> Outcome<CloseRunView> {
        self.start_statement_package_close_with_options(
            capability,
            name,
            period,
            audience,
            transition,
            description,
            StatementPackageOptions::default(),
        )
    }

    /// Require the built-in balance sheet and income statement together with
    /// every approved company layout active on the period's final day. Every
    /// selected layout needs a current issued certificate for this audience,
    /// with the same primary period, comparative columns and valuation basis.
    /// Missing or stale statements refuse before any close run is created.
    ///
    /// A retry resolves the active inventory at the run's original opening;
    /// later activations and issuances never replace its immutable task graph.
    /// Those later changes still undergo the ordinary source-currentness checks
    /// before a task or the terminal period transition can execute.
    pub fn start_statement_package_close_with_active_definitions(
        &mut self,
        capability: Capability,
        name: &str,
        period: &str,
        audience: fa_journal::IssuedTo,
        transition: PeriodTransition,
        description: &str,
    ) -> Outcome<CloseRunView> {
        self.start_statement_package_close_with_options(
            capability,
            name,
            period,
            audience,
            transition,
            description,
            StatementPackageOptions {
                include_active_definitions: true,
                include_cash_flow: false,
                include_equity_roll_forward: EquityRollForwardInclusion::Exclude,
            },
        )
    }

    /// Open a statement-package close run binding the issued balance sheet,
    /// income statement, and any requested cash-flow statement, applicable
    /// equity roll-forward, and active approved company definitions (`fa-4o0.3`).
    #[allow(clippy::too_many_arguments)]
    pub fn start_statement_package_close_with_options(
        &mut self,
        capability: Capability,
        name: &str,
        period: &str,
        audience: fa_journal::IssuedTo,
        transition: PeriodTransition,
        description: &str,
        options: StatementPackageOptions,
    ) -> Outcome<CloseRunView> {
        use fa_journal::close_run::SupplementaryStatementFamily;

        if let Err(refusal) = admit_execution(self, &capability)? {
            return Ok(Err(refusal));
        }
        let original = match self.close_run_status(name, &capability)? {
            Ok(view) => view.map(|view| view.opened_at),
            Err(refusal) => return Ok(Err(refusal)),
        };
        let at = match original {
            Some(opened_at) => fgdb_types::CommitSeq(
                opened_at
                    .0
                    .checked_sub(1)
                    .ok_or_else(|| corrupt("close opening has no preceding prefix"))?,
            ),
            None => match self.head(&capability)? {
                Ok(seq) => seq,
                Err(refusal) => return Ok(Err(refusal)),
            },
        };
        let mut definitions = Vec::new();
        for id in ["balance-sheet", "income-statement"] {
            let definition = crate::StatementDefinition::embedded(id)
                .map_err(|error| corrupt(&error.to_string()))?;
            let digest = definition
                .digest()
                .map_err(|error| corrupt(&error.to_string()))?;
            definitions.push((id.to_string(), id.to_string(), digest, None));
        }
        if options.include_active_definitions {
            let selected_period = {
                let scope = match self.read_scope(capability.holder(), &capability)? {
                    Ok(scope) => scope,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                match scope.period_at(period, Some(at))? {
                    Ok(Some(period)) => period,
                    Ok(None) => {
                        return Ok(Err(invalid(
                            "the statement package selects no declared period at its original prefix",
                        )));
                    }
                    Err(refusal) => return Ok(Err(refusal)),
                }
            };
            let last_day = selected_period
                .end
                .pred()
                .map_err(|error| corrupt(&error.to_string()))?;
            let active = match self.active_statement_definitions(&capability, last_day, at)? {
                Ok(active) => active,
                Err(refusal) => return Ok(Err(refusal)),
            };
            for active in active {
                let digest = active
                    .definition
                    .digest()
                    .map_err(|error| corrupt(&error.to_string()))?
                    .0;
                definitions.push((
                    format!("definition:{}", active.definition.name),
                    active.definition.name,
                    digest,
                    Some((active.activation, active.recorded_at)),
                ));
            }
        }
        let issuances = match self.statement_issuances(&capability, Some(period))? {
            Ok(issuances) => issuances,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let include_equity = match options.include_equity_roll_forward {
            EquityRollForwardInclusion::Exclude => false,
            EquityRollForwardInclusion::Require => true,
            EquityRollForwardInclusion::IfApplicable => {
                let already_issued = issuances.iter().any(|record| {
                    original.is_none_or(|seq| record.recorded_at < seq)
                        && record.issuance.issued_to == audience
                        && record.issuance.definition_name
                            == SupplementaryStatementFamily::EquityRollForward.definition_name()
                });
                if already_issued {
                    true
                } else {
                    match self.equity_roll_forward_applicable(&capability, period, at)? {
                        Ok(applicable) => applicable,
                        Err(refusal) => return Ok(Err(refusal)),
                    }
                }
            }
        };
        let total_tasks = definitions
            .len()
            .saturating_add(usize::from(options.include_cash_flow))
            .saturating_add(usize::from(include_equity))
            .saturating_add(1);
        if total_tasks > fa_journal::close_run::MAX_TASKS {
            return Ok(Err(invalid(format!(
                "the complete statement package needs {total_tasks} tasks, exceeding max_close_run_tasks={}; no active definition was omitted",
                fa_journal::close_run::MAX_TASKS,
            ))));
        }
        let mut columns = None;
        let mut tasks = Vec::with_capacity(total_tasks);
        let mut prerequisites = Vec::with_capacity(total_tasks.saturating_sub(1));
        for (task_id, id, digest, activation) in definitions {
            let Some(record) = issuances.iter().rev().find(|record| {
                original.is_none_or(|at| record.recorded_at < at)
                    && record.issuance.issued_to == audience
                    && record.issuance.definition_digest == digest
            }) else {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::NOT_ISSUED_TO,
                    fa_journal::exit::REFUSAL,
                    format!(
                        "the {period} statement package lacks an issued {id} for {}",
                        audience.name()
                    ),
                    "plan §7.5 / §12.1 / §12.5 (a close package requires each selected definition's issued statement for the selected audience)",
                    "certify and issue each missing statement's selected active version for this period and audience, then start the close",
                )));
            };
            let certificate =
                match self.reported_statement(&capability, &record.issuance.certificate, period)? {
                    Ok(certificate) => certificate,
                    Err(refusal) => return Ok(Err(refusal)),
                };
            let (periods, comparative, functional) = match (certificate.selection, activation) {
                (crate::ReportSelection::Statement(selection), None) => {
                    (selection.periods, selection.comparative, false)
                }
                (crate::ReportSelection::FunctionalStatement(selection), None) => {
                    (selection.periods, selection.comparative, true)
                }
                (crate::ReportSelection::CustomStatement(selection), Some((vid, at)))
                    if selection.activation == vid && selection.activated_at == at =>
                {
                    (
                        selection.periods,
                        selection.comparative,
                        selection.functional,
                    )
                }
                _ => {
                    return Err(corrupt(
                        "statement package issuance has a different retained family or approved activation",
                    ));
                }
            };
            let current_columns = (functional, comparative);
            if periods.len() != 1
                || periods[0] != period
                || columns
                    .as_ref()
                    .is_some_and(|previous| previous != &current_columns)
            {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::NOT_REPORTED_IN,
                    fa_journal::exit::REFUSAL,
                    "the issued close statements have incompatible primary periods, comparative periods or valuation bases",
                    "plan §7.5 / §12.5 (the close package reports one common period on a consistent basis)",
                    "issue every selected statement for the same single period, audience, comparative periods and valuation basis",
                )));
            }
            columns = Some(current_columns);
            prerequisites.push(task_id.clone());
            tasks.push(ReviewedCloseTask {
                id: task_id,
                depends_on: Vec::new(),
                action: ReviewedCloseAction::RequireCurrentStatementIssuance {
                    ordinal: record.issuance.ordinal,
                },
            });
        }
        if options.include_cash_flow {
            let Some(record) = issuances.iter().rev().find(|record| {
                original.is_none_or(|seq| record.recorded_at < seq)
                    && record.issuance.issued_to == audience
                    && SupplementaryStatementFamily::from_definition_name(
                        &record.issuance.definition_name,
                    )
                    .is_some_and(SupplementaryStatementFamily::is_cash_flow)
            }) else {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::NOT_ISSUED_TO,
                    fa_journal::exit::REFUSAL,
                    format!(
                        "the {period} statement package lacks an issued cash-flow statement for {}",
                        audience.name()
                    ),
                    "plan §7.5 / §12.1 / §12.5 (a complete close statement package requires an issued cash-flow statement for the selected period and audience)",
                    "certify and issue a direct, policy, split or indirect cash-flow certificate for this period and audience, then start the close",
                )));
            };
            if let Err(refusal) = self.replay_statement_issuance_checkpoint(
                period,
                record.issuance.ordinal,
                Some(at),
                &capability,
            )? {
                return Ok(Err(refusal));
            }
            prerequisites.push("cash-flow".to_string());
            tasks.push(ReviewedCloseTask {
                id: "cash-flow".to_string(),
                depends_on: Vec::new(),
                action: ReviewedCloseAction::RequireCurrentStatementIssuance {
                    ordinal: record.issuance.ordinal,
                },
            });
        }
        if include_equity {
            let Some(record) = issuances.iter().rev().find(|record| {
                original.is_none_or(|seq| record.recorded_at < seq)
                    && record.issuance.issued_to == audience
                    && record.issuance.definition_name
                        == SupplementaryStatementFamily::EquityRollForward.definition_name()
            }) else {
                return Ok(Err(fa_journal::Refusal::new(
                    fa_journal::refusal::code::NOT_ISSUED_TO,
                    fa_journal::exit::REFUSAL,
                    format!(
                        "the {period} statement package lacks an issued equity-roll-forward for {}",
                        audience.name()
                    ),
                    "plan §7.5 / §12.1 / §12.5 (when equity accounts and equity/income activity exist, the close statement package requires an issued equity roll-forward)",
                    "certify and issue an equity roll-forward certificate for this period and audience, then start the close",
                )));
            };
            if let Err(refusal) = self.replay_statement_issuance_checkpoint(
                period,
                record.issuance.ordinal,
                Some(at),
                &capability,
            )? {
                return Ok(Err(refusal));
            }
            prerequisites.push("equity-roll-forward".to_string());
            tasks.push(ReviewedCloseTask {
                id: "equity-roll-forward".to_string(),
                depends_on: Vec::new(),
                action: ReviewedCloseAction::RequireCurrentStatementIssuance {
                    ordinal: record.issuance.ordinal,
                },
            });
        }
        prerequisites.sort();
        tasks.push(ReviewedCloseTask {
            id: "finish".to_string(),
            depends_on: prerequisites,
            action: ReviewedCloseAction::PeriodTransition(transition),
        });
        self.start_close_run(capability, name, period, tasks, description)
    }

    fn equity_roll_forward_applicable(
        &self,
        capability: &Capability,
        period: &str,
        at: CommitSeq,
    ) -> Outcome<bool> {
        let chart = match self.chart_at(at, capability)? {
            Ok(chart) => chart,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // An account that became a summary keeps the equity posted to it.
        let has_equity_account = chart.accounts().values().any(|account| {
            account.account_type == fa_model::AccountType::EQUITY.0
                && (account.is_leaf || chart.is_promoted(account.vid))
        });
        if !has_equity_account {
            return Ok(Ok(false));
        }
        let tb = match self.trial_balance_at(capability, &[period.to_string()], Some(at))? {
            Ok(tb) => tb,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let has_equity_or_income_activity = tb.rows.iter().any(|row| {
            (row.debits != 0 || row.credits != 0)
                && matches!(
                    row.account_type,
                    fa_model::AccountType::EQUITY
                        | fa_model::AccountType::REVENUE
                        | fa_model::AccountType::EXPENSE
                )
        });
        Ok(Ok(has_equity_or_income_activity))
    }

    /// Execute ready tasks in lexical task-ID order, resuming from their
    /// durable native receipts. Every task obtains a fresh native basis and
    /// rechecks current authority before publication. This call never creates
    /// approvals and never executes a newly generated transition proposal.
    ///
    /// Invalid request input, initial authorization and the combined rehearsal
    /// of all unfinished draft tasks fail before any task executes. Independent
    /// reviews alone cannot establish that the drafts are compatible: together
    /// they may overspend a limit, settle the same item or claim the same key.
    /// The native rehearsal runs them in this executor's dependency order.
    /// A task refusal is returned in [`CloseRunExecution::stop`],
    /// together with progress already committed by earlier tasks. Foundation
    /// failures and cancellation propagate as outer errors; those same
    /// receipts remain available through [`Book::close_run_status`] on retry.
    pub fn execute_close_run(
        &mut self,
        name: &str,
        capability: Capability,
        description: &str,
        transition_input: Option<CloseRunTransition>,
    ) -> Outcome<CloseRunExecution> {
        self.execute_close_run_with_rehearsal(name, capability, description, transition_input, None)
    }

    /// Execute only the combined close selected by the caller's reviewed
    /// certificate. Full historical replay and current native rehearsal must
    /// agree on the graph, task receipts, exact effects and monetary result.
    /// Later relevant postings invalidate the review even when they offset.
    ///
    /// Certificate retention and approval publications alone do not invalidate
    /// it. Any changed task completion requires a fresh combined review of the
    /// remaining run, including for a completed-run retry. The caller still
    /// needs current execution authority and the terminal task's native plan
    /// and independent approvals. Certificate producer metadata grants none.
    ///
    /// This call holds the same owned book writer lease through verification
    /// and execution. Its first successful task atomically journals the selected
    /// combined review; each later task binds that digest in its native receipt.
    /// A failed first task publishes no review attachment. Bound runs cannot
    /// resume new work through an unreviewed run or single-task route.
    pub fn execute_reviewed_close_run(
        &mut self,
        name: &str,
        capability: Capability,
        description: &str,
        rehearsal: &CloseRunRehearsalCertificate,
        transition_input: Option<CloseRunTransition>,
    ) -> Outcome<CloseRunExecution> {
        self.execute_close_run_with_rehearsal(
            name,
            capability,
            description,
            transition_input,
            Some(rehearsal),
        )
    }

    fn execute_close_run_with_rehearsal(
        &mut self,
        name: &str,
        capability: Capability,
        description: &str,
        transition_input: Option<CloseRunTransition>,
        rehearsal: Option<&CloseRunRehearsalCertificate>,
    ) -> Outcome<CloseRunExecution> {
        if let Err(refusal) = admit_execution(self, &capability)? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.admit_close_run_bank_sources(name, None, None, &capability)? {
            return Ok(Err(refusal));
        }
        let mut run = match self.close_run_status(name, &capability)? {
            Ok(Some(run)) => run,
            Ok(None) => return Ok(Err(fa_journal::close_run::unknown_run(name))),
            Err(refusal) => return Ok(Err(refusal)),
        };
        if description.len() > fa_model::limits::MAX_DESCRIPTION_BYTES {
            return Ok(Err(invalid(
                "the close execution description exceeds its byte bound",
            )));
        }
        let checked_review = match rehearsal {
            Some(rehearsal) => {
                match self.checked_close_review(name, &capability, rehearsal, true)? {
                    Ok(review) => Some(review),
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
            None if !run.complete && !run.reviews.is_empty() => {
                return Ok(Err(review_invalidated(
                    name,
                    "this close run has a durable combined review; execution cannot omit it",
                )));
            }
            None => None,
        };
        if let Some(input) = &transition_input {
            if let Err(refusal) = validate_transition(self, &run, &capability, input)? {
                return Ok(Err(refusal));
            }
            // A resumed caller may retain its already-consumed transition
            // artifact. Authenticate the exact original effect and approvals
            // through the native retry path; never silently ignore them.
            if run
                .tasks
                .iter()
                .any(|task| task.id == input.task() && task.completion.is_some())
                && let CloseRunTransition::Reviewed {
                    task,
                    plan,
                    approvals,
                } = input
            {
                match self.execute_close_task(
                    name,
                    task,
                    capability.clone(),
                    description,
                    Some(plan.as_ref().clone()),
                    approvals.clone(),
                )? {
                    Ok(recorded) => run = recorded.run,
                    Err(refusal) => return Ok(Err(refusal)),
                }
            }
        }
        // Validate the whole remaining monetary sequence before publishing its
        // first task. This Book owns the writer lease throughout this call;
        // native execution still rechecks authority, witnesses and exact effects
        // at each task's transaction boundary. Historical receipts remain the
        // source of truth on restart and are never applied twice in scratch.
        if rehearsal.is_none()
            && run.tasks.iter().any(|task| {
                task.completion.is_none()
                    && run.body.tasks.iter().any(|body| {
                        body.id == task.id
                            && matches!(
                                body.action,
                                CloseTaskBodyAction::PromoteDraft { .. }
                                    | CloseTaskBodyAction::PostRecurring(_)
                            )
                    })
            })
            && let Err(refusal) =
                self.close_run_rehearsal(capability.holder(), &capability, name)?
        {
            let task = refusal.detail.as_ref().and_then(|detail| {
                detail
                    .at
                    .iter()
                    .find_map(|(key, value)| match (key, value) {
                        (&"task", fa_journal::refusal::Locus::Text(id))
                            if run.body.tasks.iter().any(|task| task.id == *id) =>
                        {
                            Some(id.clone())
                        }
                        _ => None,
                    })
            });
            return Ok(match task {
                Some(task) => Ok(CloseRunExecution {
                    run,
                    completed: Vec::new(),
                    stop: Some(CloseRunStop::Refused { task, refusal }),
                }),
                None => Err(refusal),
            });
        }
        let mut completed = Vec::new();
        for _ in 0..fa_model::limits::MAX_CLOSE_RUN_TASKS {
            if run.complete {
                return Ok(Ok(CloseRunExecution {
                    run,
                    completed,
                    stop: None,
                }));
            }
            let Some(task) = run
                .tasks
                .iter()
                .filter(|task| task.ready && task.completion.is_none())
                .min_by(|left, right| left.id.cmp(&right.id))
                .map(|task| task.id.clone())
            else {
                return Err(corrupt("an incomplete close run has no ready task"));
            };
            let action = run
                .body
                .tasks
                .iter()
                .find(|definition| definition.id == task)
                .ok_or_else(|| corrupt("a close task has no immutable definition"))?
                .action
                .clone();
            let (plan, approvals) = match action {
                CloseTaskBodyAction::PromoteDraft { .. }
                | CloseTaskBodyAction::VerifyYearEndClose { .. }
                | CloseTaskBodyAction::VerifyBankReconciliation { .. }
                | CloseTaskBodyAction::VerifyBankInstrumentCoverage { .. }
                | CloseTaskBodyAction::RequireCurrentStatementIssuance { .. }
                | CloseTaskBodyAction::PostRecurring(_) => (None, Vec::new()),
                CloseTaskBodyAction::PeriodTransition { to } => match transition_input.as_ref() {
                    None => {
                        return Ok(Ok(CloseRunExecution {
                            run,
                            completed,
                            stop: Some(CloseRunStop::TransitionRequired {
                                task,
                                to: transition(to)?,
                            }),
                        }));
                    }
                    Some(CloseRunTransition::Review {
                        task: selected,
                        reason_code,
                        idempotency_key,
                    }) if selected == &task => {
                        // An exception belongs to the one period task, so it
                        // is accepted where that task alone is planned
                        // (`close step`), never for a whole run.
                        let left_out = match self.reversals_left_out(
                            &run.body.period,
                            transition(to)?,
                            &capability,
                        )? {
                            Ok(left_out) if left_out.is_empty() => Ok(()),
                            Ok(left_out) => Err(reversals_unrecorded(
                                &run.body.period,
                                &left_out,
                                &Closing::Run { name, task: &task },
                                &capability,
                            )),
                            Err(refusal) => Err(refusal),
                        };
                        if let Err(refusal) = left_out {
                            return Ok(Ok(CloseRunExecution {
                                run,
                                completed,
                                stop: Some(CloseRunStop::Refused { task, refusal }),
                            }));
                        }
                        let stop = match self.plan_close_task_transition(
                            name,
                            &task,
                            &capability,
                            *reason_code,
                            idempotency_key,
                            description,
                        )? {
                            Ok(plan) => match self.plan_digest(&plan)? {
                                Ok(proposal_digest) => CloseRunStop::TransitionReview {
                                    task,
                                    plan: Box::new(plan),
                                    proposal_digest,
                                },
                                Err(refusal) => CloseRunStop::Refused { task, refusal },
                            },
                            Err(refusal) => CloseRunStop::Refused { task, refusal },
                        };
                        return Ok(Ok(CloseRunExecution {
                            run,
                            completed,
                            stop: Some(stop),
                        }));
                    }
                    Some(CloseRunTransition::Reviewed {
                        task: selected,
                        plan,
                        approvals,
                    }) if selected == &task => {
                        if let Err(refusal) =
                            self.admit_planned_close(plan, transition(to)?, &capability)?
                        {
                            return Ok(Ok(CloseRunExecution {
                                run,
                                completed,
                                stop: Some(CloseRunStop::Refused { task, refusal }),
                            }));
                        }
                        (Some(plan.as_ref().clone()), approvals.clone())
                    }
                    Some(_) => {
                        return Err(corrupt(
                            "a validated close transition input does not name the ready period task",
                        ));
                    }
                },
            };
            let review = match &checked_review {
                Some(review) => {
                    let head = match self.head(&capability)? {
                        Ok(seq) => seq,
                        Err(refusal) => return Ok(Err(refusal)),
                    };
                    Some(review.at_frontier(head))
                }
                None => None,
            };
            match self.execute_close_task_with_review(
                name,
                &task,
                capability.clone(),
                description,
                plan,
                approvals,
                review,
            )? {
                Ok(recorded) => {
                    run = recorded.run.clone();
                    if !recorded.already_recorded {
                        completed.push(recorded);
                    }
                }
                Err(refusal) => {
                    return Ok(Ok(CloseRunExecution {
                        run,
                        completed,
                        stop: Some(CloseRunStop::Refused { task, refusal }),
                    }));
                }
            }
        }
        if run.complete {
            Ok(Ok(CloseRunExecution {
                run,
                completed,
                stop: None,
            }))
        } else {
            Err(corrupt(
                "close execution exceeded the immutable graph's task bound",
            ))
        }
    }
}
