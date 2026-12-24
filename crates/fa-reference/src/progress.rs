//! Abstract bounded Petri-net / home-space progress model for FrankenAccounting
//! lifecycles (`fa-r8zg.49`, item 1).
//!
//! Boundary: pure `std` + `fa_time::PeriodState` (no engine imports).
//!
//! From every state accepted by the kernel, every required operational task
//! must remain reachable (either immediately or through lawful repair
//! transitions that never weaken any control). Because repairs add records,
//! an artificial record bound can manufacture a false dead end; [`check_progress`]
//! therefore checks both `base_bounds` and `base_bounds.plus_one_repair()` and
//! counts a dead end only when it persists after expanding the bounds by one
//! repair's worth of records.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use fa_time::PeriodState;

use crate::lifecycle::{ExploreOptions, LifecycleModel, StepOutcome, explore_model};

/// Bounds for the abstract lifecycle state space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgressBounds {
    pub max_holds: u8,
    pub max_repair_records: u8,
}

impl ProgressBounds {
    pub const BASE: Self = Self {
        max_holds: 1,
        max_repair_records: 1,
    };

    /// Expand every record bound by one repair's worth of records so states at
    /// the base cap cannot produce false dead ends (`fa-r8zg.49` item 1).
    #[must_use]
    pub const fn plus_one_repair(self) -> Self {
        Self {
            max_holds: self.max_holds.saturating_add(1),
            max_repair_records: self.max_repair_records.saturating_add(1),
        }
    }
}

/// Test-only switches reproducing each historical dead end from the 2026-12-22
/// reality check table (`fa-r8zg.49` discrimination requirement).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RepairSwitches {
    /// `fa-r8zg.31`: party-tagged nominal legs close with their account (v4).
    pub close_party_nominal_legs: bool,
    /// `fa-r8zg.32`: quantity units are excluded and unvalued reversed pairs cancel together.
    pub exclude_quantity_and_cancel_unvalued_pair: bool,
    /// `fa-r8zg.33`: CLI sweep records corroborated clock tick so scheduled reversals mint.
    pub cli_sweep_corroborates_clock: bool,
    /// `fa-r8zg.34`: person-selected bank match reconciles differing bank text.
    pub person_selected_bank_match: bool,
    /// `fa-r8zg.37`: a posting rule can be withdrawn so its account can close.
    pub withdraw_rule_enabled: bool,
    /// `fa-r8zg.38`: a reversed document can be re-entered via `--after-reversal`.
    pub reenter_after_reversal_enabled: bool,
    /// `fa-r8zg.51`: a contra-asset with wrong side can be corrected/replaced so depreciation succeeds.
    pub contra_asset_side_repairable: bool,
    /// `fa-r8zg.29`: offline verifier recognizes authority & capability control identities.
    pub verify_authority_controls_offline: bool,
}

impl RepairSwitches {
    #[must_use]
    pub const fn all_enabled() -> Self {
        Self {
            close_party_nominal_legs: true,
            exclude_quantity_and_cancel_unvalued_pair: true,
            cli_sweep_corroborates_clock: true,
            person_selected_bank_match: true,
            withdraw_rule_enabled: true,
            reenter_after_reversal_enabled: true,
            contra_asset_side_repairable: true,
            verify_authority_controls_offline: true,
        }
    }
}

/// Every required operational task named by `fa-r8zg.49`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RequiredTask {
    SoftCloseMonth,
    CloseMonth,
    CloseYear,
    ReconcileBankAccount,
    ProduceStatementsNativeAndFunctional,
    VerifyBundleOffline,
    VerifyTraceAndProcedureOffline,
    DeriveEventWithRule,
    WithdrawRule,
    ReopenPeriodUnderApprovedCase,
    DepreciateAsset,
    ReenterDocumentAfterReversal,
}

impl RequiredTask {
    pub const ALL: [Self; 12] = [
        Self::SoftCloseMonth,
        Self::CloseMonth,
        Self::CloseYear,
        Self::ReconcileBankAccount,
        Self::ProduceStatementsNativeAndFunctional,
        Self::VerifyBundleOffline,
        Self::VerifyTraceAndProcedureOffline,
        Self::DeriveEventWithRule,
        Self::WithdrawRule,
        Self::ReopenPeriodUnderApprovedCase,
        Self::DepreciateAsset,
        Self::ReenterDocumentAfterReversal,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SoftCloseMonth => "soft_close_month",
            Self::CloseMonth => "close_month",
            Self::CloseYear => "close_year",
            Self::ReconcileBankAccount => "reconcile_bank_account",
            Self::ProduceStatementsNativeAndFunctional => {
                "produce_statements_native_and_functional"
            }
            Self::VerifyBundleOffline => "verify_bundle_offline",
            Self::VerifyTraceAndProcedureOffline => "verify_trace_and_procedure_offline",
            Self::DeriveEventWithRule => "derive_event_with_rule",
            Self::WithdrawRule => "withdraw_rule",
            Self::ReopenPeriodUnderApprovedCase => "reopen_period_under_approved_case",
            Self::DepreciateAsset => "depreciate_asset",
            Self::ReenterDocumentAfterReversal => "reenter_document_after_reversal",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScheduleState {
    None,
    WaitingClock,
    Minted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuleState {
    None,
    Active,
    Withdrawn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BankMatchState {
    Clean,
    UnmatchedTextDiff,
    Proposed,
    Reconciled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValuationState {
    Clean,
    QuantityOnly,
    UnvaluedForeign,
    UnvaluedForeignReversedPair,
    Valued,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CaseState {
    None,
    Opened,
    Approved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DocPlaceState {
    Empty,
    Live,
    Reversed,
    Reentered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContraSideState {
    CreditNormal,
    WrongDebitNormal,
    ReplacedWithCreditNormal,
}

/// Compact abstract lifecycle state covering period states, holds, approvals,
/// schedules, rules in force, bank matches, valuations, cases, authority
/// controls, contra-asset side, party-tagged nominal legs, and document places.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleState {
    pub period: PeriodState,
    pub year_closed: bool,
    pub holds: u8,
    pub approvals: u8,
    pub schedule: ScheduleState,
    pub rule: RuleState,
    pub derived_event: bool,
    pub bank_match: BankMatchState,
    pub valuation: ValuationState,
    pub case: CaseState,
    pub has_authority_event: bool,
    pub party_nominal_present: bool,
    pub contra_side: ContraSideState,
    pub asset_depreciated: bool,
    pub doc_place: DocPlaceState,
    pub statements_produced: bool,
    pub bundle_verified_offline: bool,
    pub trace_and_proc_verified_offline: bool,
    pub repair_records: u8,
}

impl LifecycleState {
    #[must_use]
    pub const fn initial() -> Self {
        Self {
            period: PeriodState::Open,
            year_closed: false,
            holds: 0,
            approvals: 0,
            schedule: ScheduleState::None,
            rule: RuleState::None,
            derived_event: false,
            bank_match: BankMatchState::Clean,
            valuation: ValuationState::Clean,
            case: CaseState::None,
            has_authority_event: false,
            party_nominal_present: false,
            contra_side: ContraSideState::CreditNormal,
            asset_depreciated: false,
            doc_place: DocPlaceState::Empty,
            statements_produced: false,
            bundle_verified_offline: false,
            trace_and_proc_verified_offline: false,
            repair_records: 0,
        }
    }

    #[must_use]
    pub fn task_finished(self, task: RequiredTask) -> bool {
        match task {
            RequiredTask::SoftCloseMonth => matches!(
                self.period,
                PeriodState::SoftClosed | PeriodState::Closed | PeriodState::Locked
            ),
            RequiredTask::CloseMonth => {
                matches!(self.period, PeriodState::Closed | PeriodState::Locked)
            }
            RequiredTask::CloseYear => self.year_closed,
            RequiredTask::ReconcileBankAccount => self.bank_match == BankMatchState::Reconciled,
            RequiredTask::ProduceStatementsNativeAndFunctional => self.statements_produced,
            RequiredTask::VerifyBundleOffline => self.bundle_verified_offline,
            RequiredTask::VerifyTraceAndProcedureOffline => self.trace_and_proc_verified_offline,
            RequiredTask::DeriveEventWithRule => self.derived_event,
            RequiredTask::WithdrawRule => self.rule == RuleState::Withdrawn,
            RequiredTask::ReopenPeriodUnderApprovedCase => {
                self.period == PeriodState::Open && self.case == CaseState::None
            }
            RequiredTask::DepreciateAsset => self.asset_depreciated,
            RequiredTask::ReenterDocumentAfterReversal => {
                self.doc_place == DocPlaceState::Reentered
            }
        }
    }
}

/// One labeled transition in the abstract lifecycle model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transition {
    pub label: &'static str,
    pub next: LifecycleState,
}

/// Enumerate every lawful transition from `s` under `bounds` and `switches`.
///
/// Each domain operates independently on orthogonal state dimensions (matching
/// the book's actual independent sub-lifecycles), while cross-cutting blockers
/// (holds, approvals, waiting reversals, unvalued foreign items, bank text
/// mismatches, party-tagged nominal legs, authority controls, wrong contra
/// sides, and reversed document places) couple directly into the tasks they
/// affect.
#[must_use]
pub fn transitions(
    s: LifecycleState,
    bounds: ProgressBounds,
    switches: RepairSwitches,
) -> Vec<Transition> {
    let mut out = Vec::new();
    let can_repair = s.repair_records < bounds.max_repair_records;

    // 1. Operational events that create realistic book states (accepted by the kernel).
    if s.period == PeriodState::Open && s.holds < bounds.max_holds {
        out.push(Transition {
            label: "post_hold",
            next: LifecycleState {
                holds: s.holds + 1,
                ..s
            },
        });
    }
    if s.holds > 0 {
        out.push(Transition {
            label: "resolve_hold",
            next: LifecycleState {
                holds: s.holds - 1,
                ..s
            },
        });
    }
    if s.approvals < 2 {
        out.push(Transition {
            label: "record_approval",
            next: LifecycleState {
                approvals: s.approvals + 1,
                ..s
            },
        });
    }

    // 2. Period lifecycle & restatement case.
    if s.period == PeriodState::Open && s.holds == 0 && s.schedule != ScheduleState::WaitingClock {
        out.push(Transition {
            label: "period_soft_close",
            next: LifecycleState {
                period: PeriodState::SoftClosed,
                ..s
            },
        });
    }
    if matches!(s.period, PeriodState::Open | PeriodState::SoftClosed)
        && s.holds == 0
        && s.schedule != ScheduleState::WaitingClock
        && s.approvals >= 1
    {
        out.push(Transition {
            label: "period_close",
            next: LifecycleState {
                period: PeriodState::Closed,
                ..s
            },
        });
    }
    if s.period == PeriodState::Closed && s.approvals >= 2 {
        out.push(Transition {
            label: "period_lock",
            next: LifecycleState {
                period: PeriodState::Locked,
                ..s
            },
        });
    }
    if matches!(s.period, PeriodState::Closed | PeriodState::Locked) && s.case == CaseState::None {
        out.push(Transition {
            label: "case_open",
            next: LifecycleState {
                case: CaseState::Opened,
                ..s
            },
        });
    }
    if s.case == CaseState::Opened && s.approvals >= 2 {
        out.push(Transition {
            label: "case_approve",
            next: LifecycleState {
                case: CaseState::Approved,
                ..s
            },
        });
    }
    if s.case == CaseState::Approved {
        out.push(Transition {
            label: "period_reopen_under_case",
            next: LifecycleState {
                period: PeriodState::Open,
                case: CaseState::None,
                ..s
            },
        });
    }

    // 3. Scheduled reversals (`fa-r8zg.33`).
    if s.schedule == ScheduleState::None && s.period == PeriodState::Open {
        out.push(Transition {
            label: "schedule_accrual_reversal",
            next: LifecycleState {
                schedule: ScheduleState::WaitingClock,
                ..s
            },
        });
    }
    if s.schedule == ScheduleState::WaitingClock && switches.cli_sweep_corroborates_clock {
        out.push(Transition {
            label: "sweep_now_record_tick_and_mint",
            next: LifecycleState {
                schedule: ScheduleState::Minted,
                ..s
            },
        });
    }

    // 4. Posting rules (`fa-r8zg.37`).
    if matches!(s.rule, RuleState::None | RuleState::Withdrawn) && s.approvals >= 2 {
        out.push(Transition {
            label: "rule_activate",
            next: LifecycleState {
                rule: RuleState::Active,
                ..s
            },
        });
    }
    if s.rule == RuleState::Active {
        out.push(Transition {
            label: "rule_derive_event",
            next: LifecycleState {
                derived_event: true,
                ..s
            },
        });
        if switches.withdraw_rule_enabled && s.approvals >= 2 {
            out.push(Transition {
                label: "rule_withdraw",
                next: LifecycleState {
                    rule: RuleState::Withdrawn,
                    ..s
                },
            });
        }
    }

    // 5. Bank matching & reconciliation (`fa-r8zg.34`).
    if s.bank_match == BankMatchState::Clean {
        out.push(Transition {
            label: "bank_import_differing_text",
            next: LifecycleState {
                bank_match: BankMatchState::UnmatchedTextDiff,
                ..s
            },
        });
        out.push(Transition {
            label: "bank_reconcile_exact",
            next: LifecycleState {
                bank_match: BankMatchState::Reconciled,
                ..s
            },
        });
    }
    if s.bank_match == BankMatchState::UnmatchedTextDiff
        && switches.person_selected_bank_match
        && can_repair
    {
        out.push(Transition {
            label: "bank_propose_person_selected",
            next: LifecycleState {
                bank_match: BankMatchState::Proposed,
                repair_records: s.repair_records + 1,
                ..s
            },
        });
    }
    if s.bank_match == BankMatchState::Proposed && s.approvals >= 1 {
        out.push(Transition {
            label: "bank_confirm_and_reconcile",
            next: LifecycleState {
                bank_match: BankMatchState::Reconciled,
                ..s
            },
        });
    }

    // 6. Valuations & quantity units (`fa-r8zg.32`).
    if s.valuation == ValuationState::Clean && s.period == PeriodState::Open {
        out.push(Transition {
            label: "post_quantity_unit_leg",
            next: LifecycleState {
                valuation: ValuationState::QuantityOnly,
                ..s
            },
        });
        out.push(Transition {
            label: "post_unvalued_foreign_leg",
            next: LifecycleState {
                valuation: ValuationState::UnvaluedForeign,
                ..s
            },
        });
    }
    if s.valuation == ValuationState::UnvaluedForeign && can_repair {
        out.push(Transition {
            label: "reverse_unvalued_foreign_leg",
            next: LifecycleState {
                valuation: ValuationState::UnvaluedForeignReversedPair,
                repair_records: s.repair_records + 1,
                ..s
            },
        });
        out.push(Transition {
            label: "record_rate_and_value_foreign_leg",
            next: LifecycleState {
                valuation: ValuationState::Valued,
                repair_records: s.repair_records + 1,
                ..s
            },
        });
    }
    let functional_ready = match s.valuation {
        ValuationState::Clean | ValuationState::Valued => true,
        ValuationState::QuantityOnly | ValuationState::UnvaluedForeignReversedPair => {
            switches.exclude_quantity_and_cancel_unvalued_pair
        }
        ValuationState::UnvaluedForeign => false,
    };
    if functional_ready && !s.statements_produced {
        out.push(Transition {
            label: "produce_native_and_functional_statements",
            next: LifecycleState {
                statements_produced: true,
                ..s
            },
        });
    }

    // 7. Party-tagged nominal legs & year-end close (`fa-r8zg.31`).
    if !s.party_nominal_present && s.period == PeriodState::Open {
        out.push(Transition {
            label: "post_party_tagged_nominal_leg",
            next: LifecycleState {
                party_nominal_present: true,
                ..s
            },
        });
    }
    let close_allows_party = !s.party_nominal_present || switches.close_party_nominal_legs;
    if !s.year_closed
        && s.holds == 0
        && s.schedule != ScheduleState::WaitingClock
        && close_allows_party
        && functional_ready
    {
        out.push(Transition {
            label: "close_year",
            next: LifecycleState {
                year_closed: true,
                ..s
            },
        });
    }

    // 8. Authority events & offline verification (`fa-r8zg.29`, `fa-r8zg.31`).
    if !s.has_authority_event {
        out.push(Transition {
            label: "issue_or_revoke_capability",
            next: LifecycleState {
                has_authority_event: true,
                ..s
            },
        });
    }
    let offline_ok = !s.has_authority_event || switches.verify_authority_controls_offline;
    if offline_ok && !s.bundle_verified_offline {
        out.push(Transition {
            label: "verify_bundle_offline",
            next: LifecycleState {
                bundle_verified_offline: true,
                ..s
            },
        });
    }
    if offline_ok && !s.trace_and_proc_verified_offline {
        out.push(Transition {
            label: "verify_trace_and_procedure_offline",
            next: LifecycleState {
                trace_and_proc_verified_offline: true,
                ..s
            },
        });
    }

    // 9. Contra-asset normal balance & depreciation (`fa-r8zg.51`).
    if s.contra_side == ContraSideState::CreditNormal && !s.asset_depreciated {
        out.push(Transition {
            label: "import_old_template_wrong_contra_side",
            next: LifecycleState {
                contra_side: ContraSideState::WrongDebitNormal,
                ..s
            },
        });
    }
    if s.contra_side == ContraSideState::WrongDebitNormal
        && switches.contra_asset_side_repairable
        && can_repair
    {
        out.push(Transition {
            label: "open_credit_normal_contra_account",
            next: LifecycleState {
                contra_side: ContraSideState::ReplacedWithCreditNormal,
                repair_records: s.repair_records + 1,
                ..s
            },
        });
    }
    if matches!(
        s.contra_side,
        ContraSideState::CreditNormal | ContraSideState::ReplacedWithCreditNormal
    ) && !s.asset_depreciated
    {
        out.push(Transition {
            label: "depreciate_asset",
            next: LifecycleState {
                asset_depreciated: true,
                ..s
            },
        });
    }

    // 10. Numbered document place & re-entry after reversal (`fa-r8zg.38`).
    if s.doc_place == DocPlaceState::Empty {
        out.push(Transition {
            label: "post_numbered_invoice",
            next: LifecycleState {
                doc_place: DocPlaceState::Live,
                ..s
            },
        });
    }
    if s.doc_place == DocPlaceState::Live {
        out.push(Transition {
            label: "reverse_numbered_invoice",
            next: LifecycleState {
                doc_place: DocPlaceState::Reversed,
                ..s
            },
        });
    }
    if s.doc_place == DocPlaceState::Reversed && switches.reenter_after_reversal_enabled {
        out.push(Transition {
            label: "reenter_invoice_after_reversal",
            next: LifecycleState {
                doc_place: DocPlaceState::Reentered,
                ..s
            },
        });
    }

    out
}

/// One genuine dead end discovered for `task`, together with the shortest path
/// from the initial state that reaches it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadEndWitness {
    pub task: RequiredTask,
    pub state: LifecycleState,
    pub shortest_path: Vec<&'static str>,
}

/// Summary of one bounded forward+backward reachability run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundedRunSummary {
    pub bounds: ProgressBounds,
    pub reachable_states: usize,
    pub dead_ends_by_task: BTreeMap<RequiredTask, usize>,
}

/// Combined two-run progress check (`base_bounds` and `expanded_bounds`,
/// `fa-r8zg.49` item 1): a dead end is genuine iff it persists when the record
/// bounds are expanded by one repair's worth of records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgressCheckReport {
    pub base_run: BoundedRunSummary,
    pub expanded_run: BoundedRunSummary,
    pub genuine_dead_ends: Vec<DeadEndWitness>,
}

/// Run forward reachability + per-task backward home-space search over a
/// projected subset of dimensions relevant to each task, keeping the search
/// exact and fast while preserving full coupling.
/// Shared-explorer adapter for `fa-r8zg.49` home-space reachability checks.
#[derive(Clone, Copy, Debug)]
pub struct TaskProgressModel {
    pub task: RequiredTask,
    pub bounds: ProgressBounds,
    pub switches: RepairSwitches,
    pub start: LifecycleState,
}

impl LifecycleModel for TaskProgressModel {
    type State = LifecycleState;
    type Command = &'static str;

    fn name(&self) -> &'static str {
        self.task.name()
    }

    fn initial(&self) -> Self::State {
        self.start
    }

    fn commands(&self, state: &Self::State, _depth: usize) -> Vec<Self::Command> {
        task_relevant_transitions(*state, self.task, self.bounds, self.switches)
            .into_iter()
            .map(|tr| tr.label)
            .collect()
    }

    fn command_name(cmd: &Self::Command) -> &'static str {
        cmd
    }

    fn all_command_names(&self) -> &'static [&'static str] {
        &[]
    }

    fn expected_refusal_ids(&self) -> &'static [&'static str] {
        &[]
    }

    fn step(&self, state: &Self::State, cmd: &Self::Command) -> (Self::State, StepOutcome) {
        if let Some(tr) = task_relevant_transitions(*state, self.task, self.bounds, self.switches)
            .into_iter()
            .find(|t| t.label == *cmd)
        {
            (tr.next, StepOutcome::Recorded)
        } else {
            (*state, StepOutcome::Refused("transition_not_enabled"))
        }
    }

    fn check(&self, _state: &Self::State, _path: &[Self::Command]) -> Result<(), String> {
        Ok(())
    }
}

fn analyze_single_run(
    bounds: ProgressBounds,
    switches: RepairSwitches,
    start: LifecycleState,
) -> (
    BoundedRunSummary,
    BTreeMap<RequiredTask, Vec<DeadEndWitness>>,
) {
    let mut dead_ends_by_task: BTreeMap<RequiredTask, usize> = BTreeMap::new();
    let mut witnesses: BTreeMap<RequiredTask, Vec<DeadEndWitness>> = BTreeMap::new();
    let mut total_reachable = 0usize;

    for task in RequiredTask::ALL {
        // Forward BFS via the shared `fa-reference::lifecycle` explorer (fa-r8zg.53),
        // then backward reachability directly over `graph.reverse_edges`!
        let model = TaskProgressModel {
            task,
            bounds,
            switches,
            start,
        };
        let graph = explore_model(
            &model,
            ExploreOptions {
                max_depth: 64,
                merge_people: false,
                require_full_coverage: false,
            },
        );
        total_reachable += graph.states_visited();

        let mut can_finish = vec![false; graph.states.len()];
        let mut back_queue: VecDeque<usize> = VecDeque::new();
        for (idx, st) in graph.states.iter().enumerate() {
            if st.task_finished(task) {
                can_finish[idx] = true;
                back_queue.push_back(idx);
            }
        }
        while let Some(idx) = back_queue.pop_front() {
            for &pred in &graph.reverse_edges[idx] {
                if !can_finish[pred] {
                    can_finish[pred] = true;
                    back_queue.push_back(pred);
                }
            }
        }

        let mut task_dead_ends: Vec<DeadEndWitness> = graph
            .states
            .iter()
            .enumerate()
            .filter(|(idx, _)| !can_finish[*idx])
            .map(|(idx, &st)| DeadEndWitness {
                task,
                state: st,
                shortest_path: graph.shortest_paths[idx].clone(),
            })
            .collect();
        task_dead_ends.sort_by_key(|w| w.shortest_path.len());
        dead_ends_by_task.insert(task, task_dead_ends.len());
        if !task_dead_ends.is_empty() {
            witnesses.insert(task, task_dead_ends);
        }
    }

    (
        BoundedRunSummary {
            bounds,
            reachable_states: total_reachable,
            dead_ends_by_task,
        },
        witnesses,
    )
}

/// Filter `transitions` to the coupled transitions that interact with `task`
/// (preserving every cross-cutting blocker while avoiding Cartesian explosion
/// of completely orthogonal flags).
fn task_relevant_transitions(
    s: LifecycleState,
    task: RequiredTask,
    bounds: ProgressBounds,
    switches: RepairSwitches,
) -> Vec<Transition> {
    let keep = |label: &str| -> bool {
        match task {
            RequiredTask::SoftCloseMonth
            | RequiredTask::CloseMonth
            | RequiredTask::ReopenPeriodUnderApprovedCase => matches!(
                label,
                "post_hold"
                    | "resolve_hold"
                    | "record_approval"
                    | "period_soft_close"
                    | "period_close"
                    | "period_lock"
                    | "case_open"
                    | "case_approve"
                    | "period_reopen_under_case"
                    | "schedule_accrual_reversal"
                    | "sweep_now_record_tick_and_mint"
            ),
            RequiredTask::CloseYear => matches!(
                label,
                "post_hold"
                    | "resolve_hold"
                    | "schedule_accrual_reversal"
                    | "sweep_now_record_tick_and_mint"
                    | "post_quantity_unit_leg"
                    | "post_unvalued_foreign_leg"
                    | "reverse_unvalued_foreign_leg"
                    | "record_rate_and_value_foreign_leg"
                    | "post_party_tagged_nominal_leg"
                    | "close_year"
            ),
            RequiredTask::ReconcileBankAccount => matches!(
                label,
                "record_approval"
                    | "bank_import_differing_text"
                    | "bank_reconcile_exact"
                    | "bank_propose_person_selected"
                    | "bank_confirm_and_reconcile"
            ),
            RequiredTask::ProduceStatementsNativeAndFunctional => matches!(
                label,
                "post_quantity_unit_leg"
                    | "post_unvalued_foreign_leg"
                    | "reverse_unvalued_foreign_leg"
                    | "record_rate_and_value_foreign_leg"
                    | "produce_native_and_functional_statements"
            ),
            RequiredTask::VerifyBundleOffline => matches!(
                label,
                "issue_or_revoke_capability" | "verify_bundle_offline"
            ),
            RequiredTask::VerifyTraceAndProcedureOffline => matches!(
                label,
                "issue_or_revoke_capability" | "verify_trace_and_procedure_offline"
            ),
            RequiredTask::DeriveEventWithRule | RequiredTask::WithdrawRule => matches!(
                label,
                "record_approval" | "rule_activate" | "rule_derive_event" | "rule_withdraw"
            ),
            RequiredTask::DepreciateAsset => matches!(
                label,
                "import_old_template_wrong_contra_side"
                    | "open_credit_normal_contra_account"
                    | "depreciate_asset"
            ),
            RequiredTask::ReenterDocumentAfterReversal => matches!(
                label,
                "post_numbered_invoice"
                    | "reverse_numbered_invoice"
                    | "reenter_invoice_after_reversal"
            ),
        }
    };
    transitions(s, bounds, switches)
        .into_iter()
        .filter(|tr| keep(tr.label))
        .collect()
}

/// Run the full two-bound progress check (`base_bounds` and
/// `base_bounds.plus_one_repair()`). A dead end in `base_bounds` is counted as
/// genuine only if that exact state remains a dead end in `expanded_bounds`
/// (`fa-r8zg.49` item 1).
#[must_use]
pub fn check_progress(
    base_bounds: ProgressBounds,
    switches: RepairSwitches,
) -> ProgressCheckReport {
    let start = LifecycleState::initial();
    let (base_run, base_witnesses) = analyze_single_run(base_bounds, switches, start);
    let expanded_bounds = base_bounds.plus_one_repair();
    let (expanded_run, expanded_witnesses) = analyze_single_run(expanded_bounds, switches, start);

    let mut genuine_dead_ends = Vec::new();
    for (task, base_list) in base_witnesses {
        if let Some(exp_list) = expanded_witnesses.get(&task) {
            let exp_states: BTreeSet<LifecycleState> = exp_list.iter().map(|w| w.state).collect();
            for witness in base_list {
                if exp_states.contains(&witness.state) {
                    genuine_dead_ends.push(witness);
                    break;
                }
            }
        }
    }

    ProgressCheckReport {
        base_run,
        expanded_run,
        genuine_dead_ends,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_reachable_lifecycle_state_can_still_finish_every_required_task_within_the_stated_bounds()
     {
        // 1. With every repair enabled, zero genuine dead ends exist across all 12 required tasks.
        let report = check_progress(ProgressBounds::BASE, RepairSwitches::all_enabled());
        assert!(
            report.base_run.reachable_states > 0 && report.expanded_run.reachable_states > 0,
            "both bounded runs must explore non-empty state spaces"
        );
        assert!(
            report.genuine_dead_ends.is_empty(),
            "expected zero genuine dead ends across all 12 tasks; base={:?} expanded={:?} dead_ends={:?}",
            report.base_run,
            report.expanded_run,
            report.genuine_dead_ends
        );

        // 2. Discrimination: switching off each historical repair one at a time
        //    must expose a genuine dead end with a shortest path of <= 5 steps.
        /// A repair's bead, the task it unblocks, and how to switch it off.
        type RepairCase = (&'static str, RequiredTask, fn(&mut RepairSwitches));
        let cases: &[RepairCase] = &[
            ("fa-r8zg.31", RequiredTask::CloseYear, |s| {
                s.close_party_nominal_legs = false;
            }),
            (
                "fa-r8zg.32",
                RequiredTask::ProduceStatementsNativeAndFunctional,
                |s| {
                    s.exclude_quantity_and_cancel_unvalued_pair = false;
                },
            ),
            ("fa-r8zg.33", RequiredTask::CloseMonth, |s| {
                s.cli_sweep_corroborates_clock = false;
            }),
            ("fa-r8zg.34", RequiredTask::ReconcileBankAccount, |s| {
                s.person_selected_bank_match = false;
            }),
            ("fa-r8zg.37", RequiredTask::WithdrawRule, |s| {
                s.withdraw_rule_enabled = false;
            }),
            (
                "fa-r8zg.38",
                RequiredTask::ReenterDocumentAfterReversal,
                |s| {
                    s.reenter_after_reversal_enabled = false;
                },
            ),
            ("fa-r8zg.51", RequiredTask::DepreciateAsset, |s| {
                s.contra_asset_side_repairable = false;
            }),
            (
                "fa-r8zg.29",
                RequiredTask::VerifyTraceAndProcedureOffline,
                |s| {
                    s.verify_authority_controls_offline = false;
                },
            ),
        ];

        for &(bead, expected_task, disable) in cases {
            let mut sw = RepairSwitches::all_enabled();
            disable(&mut sw);
            let bad = check_progress(ProgressBounds::BASE, sw);
            let found = bad
                .genuine_dead_ends
                .iter()
                .find(|w| w.task == expected_task)
                .unwrap_or_else(|| {
                    panic!(
                        "disabling {bead} must expose a genuine dead end for {}; got {:?}",
                        expected_task.name(),
                        bad.genuine_dead_ends
                    )
                });
            assert!(
                found.shortest_path.len() <= 5,
                "disabling {bead} produced dead end path longer than 5 steps: {:?}",
                found.shortest_path
            );
        }

        // 3. Anti-false-dead-end verification: with `max_repair_records = 0`,
        //    the base run sees an artificial bound dead end for bank matching,
        //    which disappears when `plus_one_repair()` raises the cap to 1.
        let tight = ProgressBounds {
            max_holds: 1,
            max_repair_records: 0,
        };
        let tight_report = check_progress(tight, RepairSwitches::all_enabled());
        assert!(
            tight_report
                .base_run
                .dead_ends_by_task
                .get(&RequiredTask::ReconcileBankAccount)
                .copied()
                .unwrap_or(0)
                > 0,
            "tight cap=0 must trigger an artificial base dead end"
        );
        assert!(
            tight_report.genuine_dead_ends.is_empty(),
            "expanding bounds by one repair must clear the artificial cap dead end: {:?}",
            tight_report.genuine_dead_ends
        );
    }
}
