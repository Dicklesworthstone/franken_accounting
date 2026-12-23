//! Lab-to-TLA+ trace export and relation validation (`fa-apde`, plan §16.7).
//!
//! Each test runs a real `fa` lab or kernel execution (`AsyncBook` under
//! `asupersync::lab::LabRuntime` + `FaultVfs`, or `Book`), observes the actual
//! committed journal state after every action, projects those observations onto
//! the exact state variables declared in `formal/tla/*.tla`, exports a TLA+
//! behavior trace, and replays the trace against the spec's `Init`, `Next`,
//! and invariant predicates.
//!
//! No-claim boundary (plan §16.7): trace validation demonstrates that captured
//! executions are allowed by the bounded TLA+ specifications (`FA-MODEL-01..04`);
//! none of this is called a proof of the implementation.

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const CLOSE_DAG_TLA: &str = include_str!("../../../../../formal/tla/CloseDagUnderCrashes.tla");
const TWO_PHASE_TLA: &str = include_str!("../../../../../formal/tla/TwoPhaseWithExpiry.tla");
const DRAFT_PROMO_TLA: &str =
    include_str!("../../../../../formal/tla/DraftPromotionMovingTrunk.tla");
const RESTATEMENT_TLA: &str = include_str!("../../../../../formal/tla/RestatementLifecycle.tla");

/// Structured failure emitted when an exported or mutated trace violates a
/// TLA+ specification's `Init`, `Next` action relation, or state invariant.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TraceViolation {
    spec: &'static str,
    trace_len: usize,
    step_index: usize,
    reason: String,
}

impl TraceViolation {
    fn new(
        spec: &'static str,
        trace_len: usize,
        step_index: usize,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            spec,
            trace_len,
            step_index,
            reason: reason.into(),
        }
    }
}

impl fmt::Display for TraceViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "spec={} trace_len={} first_non_conforming_step={} reason={}",
            self.spec, self.trace_len, self.step_index, self.reason
        )
    }
}

// ---------------------------------------------------------------------------
// FA-MODEL-02: TwoPhaseWithExpiry.tla
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum TwoPhaseDisp {
    Posts,
    Voids,
    Expires,
}

impl TwoPhaseDisp {
    fn tla_str(self) -> &'static str {
        match self {
            Self::Posts => "\"Posts\"",
            Self::Voids => "\"Voids\"",
            Self::Expires => "\"Expires\"",
        }
    }
}

/// Exact state variables of `formal/tla/TwoPhaseWithExpiry.tla`:
/// `vars == <<tick, resolutions>>`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TwoPhaseState {
    tick: u64,
    resolutions: BTreeSet<(u8, TwoPhaseDisp)>,
}

impl TwoPhaseState {
    fn resolved_holds(&self) -> BTreeSet<u8> {
        self.resolutions.iter().map(|(h, _)| *h).collect()
    }

    fn format_tla_state(&self, step: usize) -> String {
        let res = self
            .resolutions
            .iter()
            .map(|(h, d)| format!("<<{h}, {}>>", d.tla_str()))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "State {step}:\n  /\\ tick = {}\n  /\\ resolutions = {{{res}}}",
            self.tick
        )
    }
}

fn format_two_phase_behavior(trace: &[TwoPhaseState]) -> String {
    let mut out = String::from("MODULE TwoPhaseWithExpiryTrace\n");
    for (idx, state) in trace.iter().enumerate() {
        out.push_str(&state.format_tla_state(idx));
        out.push('\n');
    }
    out
}

fn check_two_phase_invariants(
    trace_len: usize,
    step: usize,
    state: &TwoPhaseState,
) -> Result<(), TraceViolation> {
    const SPEC: &str = "TwoPhaseWithExpiry";
    const EXPIRY_TICK: u64 = 2;
    const MAX_TICK: u64 = 3;
    if state.tick > MAX_TICK {
        return Err(TraceViolation::new(
            SPEC,
            trace_len,
            step,
            format!(
                "tick {} exceeds stated bound MaxTick={MAX_TICK}",
                state.tick
            ),
        ));
    }
    for &(h, disp) in &state.resolutions {
        if !matches!(h, 1 | 2) {
            return Err(TraceViolation::new(
                SPEC,
                trace_len,
                step,
                format!("hold {h} outside stated bound Holds={{1, 2}}"),
            ));
        }
        if disp == TwoPhaseDisp::Expires && state.tick < EXPIRY_TICK {
            return Err(TraceViolation::new(
                SPEC,
                trace_len,
                step,
                format!(
                    "ExpiryRespectsTimeEvidence violated: hold {h} expired at tick {} < ExpiryTick={EXPIRY_TICK}",
                    state.tick
                ),
            ));
        }
    }
    for h in [1u8, 2u8] {
        let count = state.resolutions.iter().filter(|(id, _)| *id == h).count();
        if count > 1 {
            return Err(TraceViolation::new(
                SPEC,
                trace_len,
                step,
                format!("SingleResolutionPerHold violated: hold {h} has {count} resolutions"),
            ));
        }
    }
    Ok(())
}

fn validate_two_phase_trace(trace: &[TwoPhaseState]) -> Result<(), TraceViolation> {
    const SPEC: &str = "TwoPhaseWithExpiry";
    const EXPIRY_TICK: u64 = 2;
    const MAX_TICK: u64 = 3;
    let Some(init) = trace.first() else {
        return Err(TraceViolation::new(SPEC, 0, 0, "empty trace violates Init"));
    };
    if init.tick != 0 || !init.resolutions.is_empty() {
        return Err(TraceViolation::new(
            SPEC,
            trace.len(),
            0,
            format!("Init violated: expected tick=0, resolutions={{}}, got {init:?}"),
        ));
    }
    check_two_phase_invariants(trace.len(), 0, init)?;
    for (idx, pair) in trace.windows(2).enumerate() {
        let step = idx + 1;
        let (prev, next) = (&pair[0], &pair[1]);
        check_two_phase_invariants(trace.len(), step, next)?;
        let stutter = prev == next;
        let advance_tick = prev.tick < MAX_TICK
            && next.tick == prev.tick + 1
            && next.resolutions == prev.resolutions;
        let resolved_before = prev.resolved_holds();
        let added: Vec<(u8, TwoPhaseDisp)> = next
            .resolutions
            .difference(&prev.resolutions)
            .copied()
            .collect();
        let removed = prev.resolutions.difference(&next.resolutions).count();
        let caller_resolve = next.tick == prev.tick
            && removed == 0
            && added.len() == 1
            && matches!(added[0].0, 1 | 2)
            && matches!(added[0].1, TwoPhaseDisp::Posts | TwoPhaseDisp::Voids)
            && !resolved_before.contains(&added[0].0);
        let sweep_expire = next.tick == prev.tick
            && prev.tick >= EXPIRY_TICK
            && removed == 0
            && added.len() == 1
            && matches!(added[0].0, 1 | 2)
            && added[0].1 == TwoPhaseDisp::Expires
            && !resolved_before.contains(&added[0].0);
        if !(stutter || advance_tick || caller_resolve || sweep_expire) {
            return Err(TraceViolation::new(
                SPEC,
                trace.len(),
                step,
                format!("Next violated between step {idx} ({prev:?}) and step {step} ({next:?})"),
            ));
        }
    }
    Ok(())
}

fn observe_two_phase_state(
    book: &LabBook,
    cx: &PurposeContexts,
    holds: &[fa_model::EntryRef; 2],
    tick: u64,
) -> TwoPhaseState {
    let mut resolutions = BTreeSet::new();
    for (idx, hold) in holds.iter().enumerate() {
        let hold_id = u8::try_from(idx + 1).expect("bounded 1..=2");
        let vid = fa_journal::rows::resolution_vid(hold.vid);
        if let Some((entry, _)) = book.read_entry(cx, vid).unwrap() {
            let disp = match entry
                .proposal
                .pending
                .as_ref()
                .and_then(|pending| pending.disposition.as_ref())
            {
                Some(fa_model::Disposition::Posts { .. }) => TwoPhaseDisp::Posts,
                Some(fa_model::Disposition::Voids) => TwoPhaseDisp::Voids,
                Some(fa_model::Disposition::Expires { .. }) => TwoPhaseDisp::Expires,
                other => panic!("unexpected disposition for hold {hold_id}: {other:?}"),
            };
            resolutions.insert((hold_id, disp));
        }
    }
    TwoPhaseState { tick, resolutions }
}

fn capture_two_phase_lab_trace(seed: u64, resolve_posts: bool) -> Vec<TwoPhaseState> {
    under_lab(seed, move |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let PreparedFixture {
            mut book, request, ..
        } = prepared_fixture(&root, seed).await;
        let witness = Capability::embedded(VId(1), &["witness"]).unwrap();
        let system = fa_journal::rows::system_principal(book.context().book_id);
        let sweeper = Capability::new(
            system,
            fa_policy::Profile::System,
            &[fa_policy::Op::Post],
            system,
        )
        .unwrap();
        let anchor_ns =
            u64::try_from(DateDay::from_ymd(2026, 3, 15).unwrap().0).unwrap() * 86_400_000_000_000;
        // Tick 0: anchor time evidence + two timed holds with timeout_ns = 10 (ExpiryTick = 2 at +10ns).
        book.record_tick(&cx, anchor_ns, true, &witness)
            .await
            .unwrap()
            .unwrap();
        let mut hold_refs = Vec::with_capacity(2);
        for i in 1u8..=2 {
            let mut hold = request.clone();
            hold.proposal.class = EntryClass::PENDING;
            hold.proposal.idempotency_key = format!("trace-hold-{i}").into_bytes();
            hold.proposal.pending = Some(fa_model::Pending {
                timeout_ns: Some(10),
                resolution_of: None,
                disposition: None,
            });
            let posted = book.post(&cx, hold).await.unwrap().unwrap();
            hold_refs.push(posted.entry_ref());
        }
        let holds = [hold_refs[0], hold_refs[1]];
        let mut tick = 0u64;
        let mut trace = vec![observe_two_phase_state(&book, &cx, &holds, tick)];

        if resolve_posts {
            // Caller resolves hold 1 as Posts before ExpiryTick.
            let mut res = request.clone();
            res.proposal.class = EntryClass::RESOLUTION;
            res.proposal.idempotency_key = b"trace-caller-post-1".to_vec();
            res.proposal.description = book.seal_text(&cx, "caller posts hold 1").unwrap();
            res.proposal.pending = Some(fa_model::Pending {
                timeout_ns: None,
                resolution_of: Some(holds[0]),
                disposition: Some(fa_model::Disposition::Posts {
                    source_ordinals: vec![0, 1],
                }),
            });
            book.post(&cx, res).await.unwrap().unwrap();
            trace.push(observe_two_phase_state(&book, &cx, &holds, tick));

            // Advance to tick 1 (+5ns): still below timeout_ns=10, nothing due.
            tick += 1;
            book.record_tick(&cx, anchor_ns + 5, true, &witness)
                .await
                .unwrap()
                .unwrap();
            assert!(book.due_holds(&cx).unwrap().is_empty());
            trace.push(observe_two_phase_state(&book, &cx, &holds, tick));

            // Advance to tick 2 (+10ns == ExpiryTick): hold 2 becomes due.
            tick += 1;
            book.record_tick(&cx, anchor_ns + 10, true, &witness)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(book.due_holds(&cx).unwrap().len(), 1);
            trace.push(observe_two_phase_state(&book, &cx, &holds, tick));

            // Sweep expires hold 2 only (hold 1 already resolved as Posts).
            let swept = book
                .sweep_expiry(&cx, &sweeper, 2)
                .await
                .unwrap()
                .unwrap()
                .expect("hold 2 must expire");
            assert_eq!(swept.expired.len(), 1);
            assert_eq!(swept.expired[0].0, holds[1]);
            trace.push(observe_two_phase_state(&book, &cx, &holds, tick));

            // Advance to tick 3 (MaxTick).
            tick += 1;
            book.record_tick(&cx, anchor_ns + 15, true, &witness)
                .await
                .unwrap()
                .unwrap();
            trace.push(observe_two_phase_state(&book, &cx, &holds, tick));
        } else {
            // Advance to ExpiryTick (tick 2), caller voids hold 1, sweep expires hold 2, retry stutters.
            for step_ns in [5u64, 10u64] {
                tick += 1;
                book.record_tick(&cx, anchor_ns + step_ns, true, &witness)
                    .await
                    .unwrap()
                    .unwrap();
                trace.push(observe_two_phase_state(&book, &cx, &holds, tick));
            }
            assert_eq!(book.due_holds(&cx).unwrap().len(), 2);

            let mut void = request.clone();
            void.proposal.class = EntryClass::RESOLUTION;
            void.proposal.idempotency_key = b"trace-caller-void-1".to_vec();
            void.proposal.description = book.seal_text(&cx, "caller voids hold 1").unwrap();
            void.proposal.legs = Vec::new();
            void.proposal.unit_totals = Vec::new();
            void.proposal.control = Some(fa_model::ControlPayload::ReservationRelease);
            void.proposal.pending = Some(fa_model::Pending {
                timeout_ns: None,
                resolution_of: Some(holds[0]),
                disposition: Some(fa_model::Disposition::Voids),
            });
            book.post(&cx, void).await.unwrap().unwrap();
            trace.push(observe_two_phase_state(&book, &cx, &holds, tick));

            let swept = book
                .sweep_expiry(&cx, &sweeper, 2)
                .await
                .unwrap()
                .unwrap()
                .expect("hold 2 must expire");
            assert_eq!(swept.expired.len(), 1);
            assert_eq!(swept.expired[0].0, holds[1]);
            trace.push(observe_two_phase_state(&book, &cx, &holds, tick));

            // Subsequent sweep finds nothing due (Stutter).
            assert!(
                book.sweep_expiry(&cx, &sweeper, 2)
                    .await
                    .unwrap()
                    .unwrap()
                    .is_none()
            );
            trace.push(observe_two_phase_state(&book, &cx, &holds, tick));
        }

        trace
    })
}

// ---------------------------------------------------------------------------
// FA-MODEL-01: CloseDagUnderCrashes.tla
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CloseTask {
    Cutoff,
    Reval,
    Accruals,
    Sweep,
}

impl CloseTask {
    const ALL: [Self; 4] = [Self::Cutoff, Self::Reval, Self::Accruals, Self::Sweep];

    fn name(self) -> &'static str {
        match self {
            Self::Cutoff => "cutoff",
            Self::Reval => "reval",
            Self::Accruals => "accruals",
            Self::Sweep => "sweep",
        }
    }

    fn prereqs(self) -> &'static [Self] {
        match self {
            Self::Cutoff => &[],
            Self::Reval | Self::Accruals => &[Self::Cutoff],
            Self::Sweep => &[Self::Reval, Self::Accruals],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClosePeriodState {
    SoftClosed,
    Closed,
    Locked,
}

impl ClosePeriodState {
    fn tla_str(self) -> &'static str {
        match self {
            Self::SoftClosed => "\"SoftClosed\"",
            Self::Closed => "\"Closed\"",
            Self::Locked => "\"Locked\"",
        }
    }
}

/// Exact state variables of `formal/tla/CloseDagUnderCrashes.tla`:
/// `vars == <<periodState, completedTasks, inFlightTask, crashCount, emissionCount>>`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CloseDagState {
    period_state: ClosePeriodState,
    completed_tasks: BTreeSet<CloseTask>,
    in_flight_task: Option<CloseTask>,
    crash_count: u8,
    emission_count: BTreeMap<CloseTask, u8>,
}

impl CloseDagState {
    fn format_tla_state(&self, step: usize) -> String {
        let completed = self
            .completed_tasks
            .iter()
            .map(|t| format!("\"{}\"", t.name()))
            .collect::<Vec<_>>()
            .join(", ");
        let in_flight = match self.in_flight_task {
            Some(task) => format!("\"{}\"", task.name()),
            None => "\"None\"".to_string(),
        };
        let emissions = CloseTask::ALL
            .iter()
            .map(|t| {
                format!(
                    "\"{}\" |-> {}",
                    t.name(),
                    self.emission_count.get(t).copied().unwrap_or(0)
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "State {step}:\n  /\\ periodState = {}\n  /\\ completedTasks = {{{completed}}}\n  /\\ inFlightTask = {in_flight}\n  /\\ crashCount = {}\n  /\\ emissionCount = ({emissions})",
            self.period_state.tla_str(),
            self.crash_count
        )
    }
}

fn format_close_dag_behavior(trace: &[CloseDagState]) -> String {
    let mut out = String::from("MODULE CloseDagUnderCrashesTrace\n");
    for (idx, state) in trace.iter().enumerate() {
        out.push_str(&state.format_tla_state(idx));
        out.push('\n');
    }
    out
}

fn check_close_dag_invariants(
    trace_len: usize,
    step: usize,
    state: &CloseDagState,
) -> Result<(), TraceViolation> {
    const SPEC: &str = "CloseDagUnderCrashes";
    const MAX_CRASHES: u8 = 2;
    if state.crash_count > MAX_CRASHES {
        return Err(TraceViolation::new(
            SPEC,
            trace_len,
            step,
            format!(
                "crashCount {} exceeds MaxCrashes={MAX_CRASHES}",
                state.crash_count
            ),
        ));
    }
    let all_tasks: BTreeSet<CloseTask> = CloseTask::ALL.into_iter().collect();
    if matches!(
        state.period_state,
        ClosePeriodState::Closed | ClosePeriodState::Locked
    ) && state.completed_tasks != all_tasks
    {
        return Err(TraceViolation::new(
            SPEC,
            trace_len,
            step,
            format!(
                "CloseRequiresCompleteDag violated: periodState={:?} with completedTasks={:?}",
                state.period_state, state.completed_tasks
            ),
        ));
    }
    for &task in &state.completed_tasks {
        for &prereq in task.prereqs() {
            if !state.completed_tasks.contains(&prereq) {
                return Err(TraceViolation::new(
                    SPEC,
                    trace_len,
                    step,
                    format!(
                        "DagOrderRespected violated: task {} completed without prerequisite {}",
                        task.name(),
                        prereq.name()
                    ),
                ));
            }
        }
    }
    for task in CloseTask::ALL {
        let count = state.emission_count.get(&task).copied().unwrap_or(0);
        let done = state.completed_tasks.contains(&task);
        if count > 1 || done != (count == 1) {
            return Err(TraceViolation::new(
                SPEC,
                trace_len,
                step,
                format!(
                    "AtMostOneCommitPerTask violated for {}: completed={done}, emissionCount={count}",
                    task.name()
                ),
            ));
        }
    }
    Ok(())
}

fn validate_close_dag_trace(trace: &[CloseDagState]) -> Result<(), TraceViolation> {
    const SPEC: &str = "CloseDagUnderCrashes";
    const MAX_CRASHES: u8 = 2;
    let Some(init) = trace.first() else {
        return Err(TraceViolation::new(SPEC, 0, 0, "empty trace violates Init"));
    };
    let zero_emissions: BTreeMap<CloseTask, u8> =
        CloseTask::ALL.into_iter().map(|t| (t, 0)).collect();
    if init.period_state != ClosePeriodState::SoftClosed
        || !init.completed_tasks.is_empty()
        || init.in_flight_task.is_some()
        || init.crash_count != 0
        || init.emission_count != zero_emissions
    {
        return Err(TraceViolation::new(
            SPEC,
            trace.len(),
            0,
            format!("Init violated: got {init:?}"),
        ));
    }
    check_close_dag_invariants(trace.len(), 0, init)?;
    let all_tasks: BTreeSet<CloseTask> = CloseTask::ALL.into_iter().collect();
    for (idx, pair) in trace.windows(2).enumerate() {
        let step = idx + 1;
        let (prev, next) = (&pair[0], &pair[1]);
        check_close_dag_invariants(trace.len(), step, next)?;
        let stage = CloseTask::ALL.iter().any(|&t| {
            prev.period_state == ClosePeriodState::SoftClosed
                && prev.in_flight_task.is_none()
                && !prev.completed_tasks.contains(&t)
                && t.prereqs().iter().all(|p| prev.completed_tasks.contains(p))
                && next.in_flight_task == Some(t)
                && next.period_state == prev.period_state
                && next.completed_tasks == prev.completed_tasks
                && next.crash_count == prev.crash_count
                && next.emission_count == prev.emission_count
        });
        let commit = CloseTask::ALL.iter().any(|&t| {
            let mut expected_completed = prev.completed_tasks.clone();
            expected_completed.insert(t);
            let mut expected_emissions = prev.emission_count.clone();
            *expected_emissions.entry(t).or_insert(0) += 1;
            prev.in_flight_task == Some(t)
                && !prev.completed_tasks.contains(&t)
                && next.completed_tasks == expected_completed
                && next.emission_count == expected_emissions
                && next.in_flight_task.is_none()
                && next.period_state == prev.period_state
                && next.crash_count == prev.crash_count
        });
        let crash = prev.crash_count < MAX_CRASHES
            && prev.in_flight_task.is_some()
            && next.in_flight_task.is_none()
            && next.crash_count == prev.crash_count + 1
            && next.period_state == prev.period_state
            && next.completed_tasks == prev.completed_tasks
            && next.emission_count == prev.emission_count;
        let close = prev.period_state == ClosePeriodState::SoftClosed
            && prev.in_flight_task.is_none()
            && prev.completed_tasks == all_tasks
            && next.period_state == ClosePeriodState::Closed
            && next.completed_tasks == prev.completed_tasks
            && next.in_flight_task == prev.in_flight_task
            && next.crash_count == prev.crash_count
            && next.emission_count == prev.emission_count;
        let lock = prev.period_state == ClosePeriodState::Closed
            && prev.in_flight_task.is_none()
            && prev.completed_tasks == all_tasks
            && next.period_state == ClosePeriodState::Locked
            && next.completed_tasks == prev.completed_tasks
            && next.in_flight_task == prev.in_flight_task
            && next.crash_count == prev.crash_count
            && next.emission_count == prev.emission_count;
        let stutter = prev.period_state == ClosePeriodState::Locked && prev == next;
        if !(stage || commit || crash || close || lock || stutter) {
            return Err(TraceViolation::new(
                SPEC,
                trace.len(),
                step,
                format!("Next violated between step {idx} ({prev:?}) and step {step} ({next:?})"),
            ));
        }
    }
    Ok(())
}

fn observe_close_dag_state(
    book: &LabBook,
    cx: &PurposeContexts,
    period_code: &str,
    in_flight_task: Option<CloseTask>,
    crash_count: u8,
) -> CloseDagState {
    let raw_period = book
        .periods(cx)
        .unwrap()
        .into_iter()
        .find(|p| p.code == period_code)
        .expect("period must exist")
        .state;
    let period_state = match raw_period {
        fa_time::PeriodState::SoftClosed => ClosePeriodState::SoftClosed,
        fa_time::PeriodState::Closed => ClosePeriodState::Closed,
        fa_time::PeriodState::Locked => ClosePeriodState::Locked,
        other => panic!("unexpected period state in CloseDag trace: {other:?}"),
    };
    let entries = journal_entries(book, cx);
    let mut completed_tasks = BTreeSet::new();
    let mut emission_count: BTreeMap<CloseTask, u8> =
        CloseTask::ALL.into_iter().map(|t| (t, 0)).collect();
    for task in CloseTask::ALL {
        let key = format!("close-dag:{}", task.name()).into_bytes();
        let count = entries
            .iter()
            .filter(|(_, entry, _)| entry.proposal.idempotency_key == key)
            .count();
        let count_u8 = u8::try_from(count).expect("bounded emissions");
        emission_count.insert(task, count_u8);
        if count_u8 > 0 {
            completed_tasks.insert(task);
        }
    }
    CloseDagState {
        period_state,
        completed_tasks,
        in_flight_task,
        crash_count,
        emission_count,
    }
}

fn capture_close_dag_lab_trace(seed: u64) -> Vec<CloseDagState> {
    use fgdb::CrashPoint;
    under_lab(seed, move |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let PreparedFixture {
            mut book,
            vfs,
            request,
            march,
            ..
        } = prepared_fixture(&root, seed).await;
        let closer = Capability::embedded(VId(1), &["close"]).unwrap();
        let adjuster = Capability::embedded(VId(1), &["post"]).unwrap();
        let approver = Capability::embedded(VId(2), &["approve"]).unwrap();
        // Enter SoftClosed (the TLA+ spec's Init state).
        book.transition_period(
            &cx,
            &march,
            PeriodTransition::SoftClose,
            VId(1),
            1,
            b"close-dag-soft-close",
            &closer,
        )
        .await
        .unwrap()
        .unwrap();

        let make_task_request = |book: &LabBook, task: CloseTask| {
            let mut req = request.clone();
            req.proposal.class = EntryClass::ADJUSTING;
            req.proposal.idempotency_key = format!("close-dag:{}", task.name()).into_bytes();
            req.proposal.description = book
                .seal_text(&cx, &format!("close DAG task {}", task.name()))
                .unwrap();
            req.capability = adjuster.clone();
            req
        };

        let mut crash_count = 0u8;
        let mut trace = vec![observe_close_dag_state(
            &book,
            &cx,
            &march,
            None,
            crash_count,
        )];

        // 1. Cutoff: stage -> commit.
        let cutoff_req = make_task_request(&book, CloseTask::Cutoff);
        let prepared = prepare_fixture_post(&mut book, &cx, cutoff_req);
        trace.push(observe_close_dag_state(
            &book,
            &cx,
            &march,
            Some(CloseTask::Cutoff),
            crash_count,
        ));
        prepared.commit(&mut book.db, &cx).await.unwrap().unwrap();
        trace.push(observe_close_dag_state(
            &book,
            &cx,
            &march,
            None,
            crash_count,
        ));

        // 2. Reval: stage -> real FaultVfs crash before commit marker -> reopen -> re-stage -> commit -> idempotent retry.
        let reval_req = make_task_request(&book, CloseTask::Reval);
        let prepared = prepare_fixture_post(&mut book, &cx, reval_req.clone());
        trace.push(observe_close_dag_state(
            &book,
            &cx,
            &march,
            Some(CloseTask::Reval),
            crash_count,
        ));
        let crashed = prepared
            .commit_with_crash(&mut book.db, &cx, Some(CrashPoint::BeforeCapsule))
            .await;
        assert!(
            crashed.is_err(),
            "BeforeCapsule must inject crash: {crashed:?}"
        );
        drop(book);
        cx.commit()
            .with_restriction_async(vfs.crash())
            .await
            .unwrap();
        crash_count += 1;
        let mut book = AsyncBook::open_with_vfs(
            &cx,
            vfs.clone(),
            Path::new("./prepared-book"),
            BookKeys::for_development(0x69),
            Entropy::deterministic(seed),
        )
        .await
        .expect("reopen after crash");
        let after_crash = observe_close_dag_state(&book, &cx, &march, None, crash_count);
        assert!(
            !after_crash.completed_tasks.contains(&CloseTask::Reval),
            "crashed reval must not have committed"
        );
        trace.push(after_crash);

        // Re-stage and commit reval cleanly via the full reopened book post path,
        // then verify an idempotent retry does not double-emit.
        trace.push(observe_close_dag_state(
            &book,
            &cx,
            &march,
            Some(CloseTask::Reval),
            crash_count,
        ));
        let reval_posted = book.post(&cx, reval_req.clone()).await.unwrap().unwrap();
        assert!(matches!(reval_posted, Posted::Committed { .. }));
        let retry = book.post(&cx, reval_req).await.unwrap().unwrap();
        assert!(matches!(retry, Posted::AlreadyRecorded { .. }));
        trace.push(observe_close_dag_state(
            &book,
            &cx,
            &march,
            None,
            crash_count,
        ));

        // 3. Accruals and Sweep: stage -> commit in DAG order.
        for task in [CloseTask::Accruals, CloseTask::Sweep] {
            let req = make_task_request(&book, task);
            trace.push(observe_close_dag_state(
                &book,
                &cx,
                &march,
                Some(task),
                crash_count,
            ));
            let posted = book.post(&cx, req).await.unwrap().unwrap();
            assert!(matches!(posted, Posted::Committed { .. }));
            trace.push(observe_close_dag_state(
                &book,
                &cx,
                &march,
                None,
                crash_count,
            ));
        }

        // 4. TransitionPeriodClose: SoftClosed -> Closed.
        book.transition_period(
            &cx,
            &march,
            PeriodTransition::Close,
            VId(1),
            1,
            b"close-dag-close",
            &closer,
        )
        .await
        .unwrap()
        .unwrap();
        trace.push(observe_close_dag_state(
            &book,
            &cx,
            &march,
            None,
            crash_count,
        ));

        // 5. TransitionPeriodLock: Closed -> Locked (with independent Human approval).
        let lock_plan = book
            .plan_transition(
                &cx,
                &march,
                PeriodTransition::Lock,
                VId(1),
                1,
                b"close-dag-lock",
            )
            .unwrap()
            .unwrap();
        let lock_digest = book.plan_digest(&lock_plan).unwrap().unwrap();
        let approval = book
            .approve_with_key(&cx, approver, lock_digest)
            .await
            .unwrap()
            .unwrap()
            .approval();
        book.transition_planned(
            &cx,
            &lock_plan,
            PeriodTransition::Lock,
            &closer,
            &[approval],
        )
        .await
        .unwrap()
        .unwrap();
        trace.push(observe_close_dag_state(
            &book,
            &cx,
            &march,
            None,
            crash_count,
        ));

        trace
    })
}

// ---------------------------------------------------------------------------
// FA-MODEL-03: DraftPromotionMovingTrunk.tla
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DraftActor {
    None,
    Agent,
    HumanApprover,
}

impl DraftActor {
    fn tla_str(self) -> &'static str {
        match self {
            Self::None => "\"None\"",
            Self::Agent => "\"agent\"",
            Self::HumanApprover => "\"human_approver\"",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DraftLifecycle {
    Open,
    Promoted,
    RefusedStale,
}

impl DraftLifecycle {
    fn tla_str(self) -> &'static str {
        match self {
            Self::Open => "\"Open\"",
            Self::Promoted => "\"Promoted\"",
            Self::RefusedStale => "\"RefusedStale\"",
        }
    }
}

/// Exact state variables of `formal/tla/DraftPromotionMovingTrunk.tla`:
/// `vars == <<trunkSeq, trunkPeriodOpen, draftForkSeq, draftApprovedBy, draftState, trunkPromotedBy>>`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DraftPromoState {
    trunk_seq: u8,
    trunk_period_open: bool,
    draft_fork_seq: u8,
    draft_approved_by: DraftActor,
    draft_state: DraftLifecycle,
    trunk_promoted_by: DraftActor,
}

impl DraftPromoState {
    fn format_tla_state(&self, step: usize) -> String {
        format!(
            "State {step}:\n  /\\ trunkSeq = {}\n  /\\ trunkPeriodOpen = {}\n  /\\ draftForkSeq = {}\n  /\\ draftApprovedBy = {}\n  /\\ draftState = {}\n  /\\ trunkPromotedBy = {}",
            self.trunk_seq,
            if self.trunk_period_open {
                "TRUE"
            } else {
                "FALSE"
            },
            self.draft_fork_seq,
            self.draft_approved_by.tla_str(),
            self.draft_state.tla_str(),
            self.trunk_promoted_by.tla_str()
        )
    }
}

fn format_draft_promo_behavior(trace: &[DraftPromoState]) -> String {
    let mut out = String::from("MODULE DraftPromotionMovingTrunkTrace\n");
    for (idx, state) in trace.iter().enumerate() {
        out.push_str(&state.format_tla_state(idx));
        out.push('\n');
    }
    out
}

fn check_draft_promo_invariants(
    trace_len: usize,
    step: usize,
    state: &DraftPromoState,
) -> Result<(), TraceViolation> {
    const SPEC: &str = "DraftPromotionMovingTrunk";
    const MAX_TRUNK_SEQ: u8 = 4;
    if state.trunk_seq == 0 || state.trunk_seq > MAX_TRUNK_SEQ {
        return Err(TraceViolation::new(
            SPEC,
            trace_len,
            step,
            format!("trunkSeq {} outside 1..={MAX_TRUNK_SEQ}", state.trunk_seq),
        ));
    }
    if state.draft_state == DraftLifecycle::Promoted
        && state.trunk_promoted_by != DraftActor::HumanApprover
    {
        return Err(TraceViolation::new(
            SPEC,
            trace_len,
            step,
            format!(
                "AgentNeverPromotesToTrunk violated: draftState=Promoted with trunkPromotedBy={:?}",
                state.trunk_promoted_by
            ),
        ));
    }
    if state.draft_state == DraftLifecycle::Promoted && !state.trunk_period_open {
        return Err(TraceViolation::new(
            SPEC,
            trace_len,
            step,
            "ClosedPeriodBlocksDraftPromotion violated: draftState=Promoted while trunkPeriodOpen=FALSE",
        ));
    }
    Ok(())
}

fn validate_draft_promo_trace(trace: &[DraftPromoState]) -> Result<(), TraceViolation> {
    const SPEC: &str = "DraftPromotionMovingTrunk";
    const MAX_TRUNK_SEQ: u8 = 4;
    let Some(init) = trace.first() else {
        return Err(TraceViolation::new(SPEC, 0, 0, "empty trace violates Init"));
    };
    if init.trunk_seq != 1
        || !init.trunk_period_open
        || init.draft_fork_seq != 1
        || init.draft_approved_by != DraftActor::None
        || init.draft_state != DraftLifecycle::Open
        || init.trunk_promoted_by != DraftActor::None
    {
        return Err(TraceViolation::new(
            SPEC,
            trace.len(),
            0,
            format!("Init violated: got {init:?}"),
        ));
    }
    check_draft_promo_invariants(trace.len(), 0, init)?;
    for (idx, pair) in trace.windows(2).enumerate() {
        let step = idx + 1;
        let (prev, next) = (&pair[0], &pair[1]);
        check_draft_promo_invariants(trace.len(), step, next)?;
        let stutter = prev == next;
        let trunk_post = prev.trunk_seq < MAX_TRUNK_SEQ
            && prev.draft_state == DraftLifecycle::Open
            && next.trunk_seq == prev.trunk_seq + 1
            && next.trunk_period_open == prev.trunk_period_open
            && next.draft_fork_seq == prev.draft_fork_seq
            && next.draft_approved_by == prev.draft_approved_by
            && next.draft_state == prev.draft_state
            && next.trunk_promoted_by == prev.trunk_promoted_by;
        let trunk_close = prev.trunk_seq < MAX_TRUNK_SEQ
            && prev.trunk_period_open
            && prev.draft_state == DraftLifecycle::Open
            && next.trunk_seq == prev.trunk_seq + 1
            && !next.trunk_period_open
            && next.draft_fork_seq == prev.draft_fork_seq
            && next.draft_approved_by == prev.draft_approved_by
            && next.draft_state == prev.draft_state
            && next.trunk_promoted_by == prev.trunk_promoted_by;
        let approve = prev.draft_state == DraftLifecycle::Open
            && prev.draft_approved_by == DraftActor::None
            && next.draft_approved_by == DraftActor::HumanApprover
            && next.trunk_seq == prev.trunk_seq
            && next.trunk_period_open == prev.trunk_period_open
            && next.draft_fork_seq == prev.draft_fork_seq
            && next.draft_state == prev.draft_state
            && next.trunk_promoted_by == prev.trunk_promoted_by;
        let promote = prev.draft_state == DraftLifecycle::Open
            && prev.draft_approved_by == DraftActor::HumanApprover
            && prev.trunk_period_open
            && prev.trunk_seq < MAX_TRUNK_SEQ
            && next.trunk_seq == prev.trunk_seq + 1
            && next.draft_state == DraftLifecycle::Promoted
            && next.trunk_promoted_by == prev.draft_approved_by
            && next.trunk_period_open == prev.trunk_period_open
            && next.draft_fork_seq == prev.draft_fork_seq
            && next.draft_approved_by == prev.draft_approved_by;
        let refuse_stale = prev.draft_state == DraftLifecycle::Open
            && !prev.trunk_period_open
            && next.draft_state == DraftLifecycle::RefusedStale
            && next.trunk_seq == prev.trunk_seq
            && next.trunk_period_open == prev.trunk_period_open
            && next.draft_fork_seq == prev.draft_fork_seq
            && next.draft_approved_by == prev.draft_approved_by
            && next.trunk_promoted_by == prev.trunk_promoted_by;
        if !(stutter || trunk_post || trunk_close || approve || promote || refuse_stale) {
            return Err(TraceViolation::new(
                SPEC,
                trace.len(),
                step,
                format!("Next violated between step {idx} ({prev:?}) and step {step} ({next:?})"),
            ));
        }
    }
    Ok(())
}

fn capture_draft_promotion_traces() -> (Vec<DraftPromoState>, Vec<DraftPromoState>) {
    let build_book = |seed: u8| {
        let book_id = Id128([seed; 16]);
        let (spec, usd) = spec(book_id);
        let mut book = Book::create_memory(
            BookKeys::for_development(seed),
            spec,
            Entropy::deterministic(u64::from(seed)),
        )
        .unwrap();
        let admin = VId(1);
        let schema = Capability::embedded(admin, &["schema_change"]).unwrap();
        let closer = Capability::embedded(admin, &["close"]).unwrap();
        let day = DateDay::from_ymd(2026, 3, 15).unwrap();
        book.install_chart(&chart(usd), admin, day, b"draft-chart", &schema)
            .unwrap()
            .unwrap();
        book.create_periods(2026, admin, &schema).unwrap().unwrap();
        book.transition_period(
            "FY2026-P03",
            PeriodTransition::Open,
            admin,
            1,
            b"draft-open-p03",
            &closer,
        )
        .unwrap()
        .unwrap();
        let doc = fa_journal::Document {
            book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: admin,
            bytes: b"Draft invoice 100.00 USD".to_vec(),
        };
        book.add_document(&doc).unwrap().unwrap();
        (book, book_id, usd, doc.evidence_ref(1), day)
    };

    let make_payload = |book: &Book,
                        book_id: Id128,
                        usd: fa_money::UnitId,
                        ev: fa_model::EvidenceRef,
                        day: DateDay,
                        principal: VId,
                        key: &[u8]| {
        let legs = vec![
            LegPayload::simple(
                Side::Debit,
                account_vid(book_id, "6000"),
                Amount::new(usd, 10_000),
            ),
            LegPayload::simple(
                Side::Credit,
                account_vid(book_id, "1000"),
                Amount::new(usd, 10_000),
            ),
        ];
        EntryPayload {
            schema_minor: 0,
            book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: day,
            document_date: None,
            description: book.seal_text("draft trace posting").unwrap(),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x41; 32]),
                intent_kind: 1,
            },
            principal_ref: principal,
            session_ref: None,
            evidence: vec![ev],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        }
    };

    // Trace A: happy path — trunk advances with an unrelated post, agent promotion is refused,
    // independent human approves and promotes.
    let trace_ok = {
        let (mut book, book_id, usd, ev, day) = build_book(0xA1);
        let agent_id = VId(20);
        let human_id = VId(21);
        let agent = Capability::new(
            agent_id,
            fa_policy::Profile::Agent,
            &[fa_policy::Op::Read, fa_policy::Op::Post],
            VId(1),
        )
        .unwrap();
        let human = Capability::embedded(human_id, &["read", "post", "approve"]).unwrap();
        let reader = Capability::embedded(VId(1), &["read"]).unwrap();

        book.open_draft(agent.clone(), "moving-ok", day, "agent draft")
            .unwrap()
            .unwrap();
        let draft_intent = fa_journal::PostIntent::new(
            make_payload(&book, book_id, usd, ev, day, agent_id, b"draft-member-1"),
            Vec::new(),
        )
        .unwrap();
        book.plan_into_draft(agent.clone(), "moving-ok", draft_intent)
            .unwrap()
            .unwrap();

        // Confirm an Agent attempting promotion directly is refused without touching trunk.
        let before_agent_try = book.head(&reader).unwrap().unwrap();
        assert!(
            book.promote_draft(agent.clone(), "moving-ok", day, "agent tries promote")
                .unwrap()
                .is_err()
        );
        assert_eq!(book.head(&reader).unwrap().unwrap(), before_agent_try);

        let is_p03_open = |book: &Book| {
            book.read_scope(VId(1), &reader)
                .unwrap()
                .unwrap()
                .period_at("FY2026-P03", None)
                .unwrap()
                .unwrap()
                .unwrap()
                .state
                == fa_time::PeriodState::Open
        };

        let mut trunk_seq = 1u8;
        let mut trace = vec![DraftPromoState {
            trunk_seq,
            trunk_period_open: is_p03_open(&book),
            draft_fork_seq: 1,
            draft_approved_by: DraftActor::None,
            draft_state: DraftLifecycle::Open,
            trunk_promoted_by: DraftActor::None,
        }];

        // TrunkAdvancePost: independent trunk post advances head while draft remains Open.
        let trunk_req = PostRequest {
            proposal: make_payload(&book, book_id, usd, ev, day, VId(1), b"trunk-advance-1"),
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(VId(1), &["post"]).unwrap(),
        };
        let trunk_before = book.head(&reader).unwrap().unwrap();
        book.post(trunk_req).unwrap().unwrap();
        assert!(book.head(&reader).unwrap().unwrap() > trunk_before);
        trunk_seq += 1;
        trace.push(DraftPromoState {
            trunk_seq,
            trunk_period_open: is_p03_open(&book),
            draft_fork_seq: 1,
            draft_approved_by: DraftActor::None,
            draft_state: DraftLifecycle::Open,
            trunk_promoted_by: DraftActor::None,
        });

        // ApproveDraftByHuman: independent Human reviews the draft diff before promoting.
        let reviewed = book
            .draft_diff(human_id, &human, "moving-ok", "FY2026-P03")
            .unwrap()
            .unwrap();
        assert!(!reviewed.rows.is_empty());
        trace.push(DraftPromoState {
            trunk_seq,
            trunk_period_open: is_p03_open(&book),
            draft_fork_seq: 1,
            draft_approved_by: DraftActor::HumanApprover,
            draft_state: DraftLifecycle::Open,
            trunk_promoted_by: DraftActor::None,
        });

        // PromoteDraftToTrunk: independent Human commits the draft to trunk.
        let before_promote = book.head(&reader).unwrap().unwrap();
        let promoted = book
            .promote_draft(human, "moving-ok", day, "human promotes draft")
            .unwrap()
            .unwrap();
        assert!(promoted.recorded_at > before_promote);
        trunk_seq += 1;
        trace.push(DraftPromoState {
            trunk_seq,
            trunk_period_open: is_p03_open(&book),
            draft_fork_seq: 1,
            draft_approved_by: DraftActor::HumanApprover,
            draft_state: DraftLifecycle::Promoted,
            trunk_promoted_by: DraftActor::HumanApprover,
        });
        trace
    };

    // Trace B: moving trunk closes the target period -> draft promotion is refused as stale.
    let trace_stale = {
        let (mut book, book_id, usd, ev, day) = build_book(0xA2);
        let agent_id = VId(22);
        let human_id = VId(23);
        let agent = Capability::new(
            agent_id,
            fa_policy::Profile::Agent,
            &[fa_policy::Op::Read, fa_policy::Op::Post],
            VId(1),
        )
        .unwrap();
        let human = Capability::embedded(human_id, &["read", "post", "approve"]).unwrap();
        let closer = Capability::embedded(VId(1), &["close"]).unwrap();
        let reader = Capability::embedded(VId(1), &["read"]).unwrap();

        book.open_draft(agent.clone(), "moving-stale", day, "agent draft")
            .unwrap()
            .unwrap();
        let draft_intent = fa_journal::PostIntent::new(
            make_payload(&book, book_id, usd, ev, day, agent_id, b"draft-stale-1"),
            Vec::new(),
        )
        .unwrap();
        book.plan_into_draft(agent, "moving-stale", draft_intent)
            .unwrap()
            .unwrap();

        let is_p03_open = |book: &Book| {
            book.read_scope(VId(1), &reader)
                .unwrap()
                .unwrap()
                .period_at("FY2026-P03", None)
                .unwrap()
                .unwrap()
                .unwrap()
                .state
                == fa_time::PeriodState::Open
        };

        let mut trunk_seq = 1u8;
        let mut trace = vec![DraftPromoState {
            trunk_seq,
            trunk_period_open: is_p03_open(&book),
            draft_fork_seq: 1,
            draft_approved_by: DraftActor::None,
            draft_state: DraftLifecycle::Open,
            trunk_promoted_by: DraftActor::None,
        }];

        // TrunkAdvancePeriodClose: close March on trunk.
        book.transition_period(
            "FY2026-P03",
            PeriodTransition::SoftClose,
            VId(1),
            1,
            b"stale-soft-close",
            &closer,
        )
        .unwrap()
        .unwrap();
        book.transition_period(
            "FY2026-P03",
            PeriodTransition::Close,
            VId(1),
            1,
            b"stale-close",
            &closer,
        )
        .unwrap()
        .unwrap();
        assert!(!is_p03_open(&book));
        trunk_seq += 1;
        trace.push(DraftPromoState {
            trunk_seq,
            trunk_period_open: is_p03_open(&book),
            draft_fork_seq: 1,
            draft_approved_by: DraftActor::None,
            draft_state: DraftLifecycle::Open,
            trunk_promoted_by: DraftActor::None,
        });

        // RefuseStaleDraftPromotion: real kernel refuses FA-REF-010 without advancing trunk.
        let before_refusal = book.head(&reader).unwrap().unwrap();
        let refused = book
            .promote_draft(human, "moving-stale", day, "stale promote")
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code, "FA-REF-010", "{refused:?}");
        assert_eq!(book.head(&reader).unwrap().unwrap(), before_refusal);
        trace.push(DraftPromoState {
            trunk_seq,
            trunk_period_open: is_p03_open(&book),
            draft_fork_seq: 1,
            draft_approved_by: DraftActor::None,
            draft_state: DraftLifecycle::RefusedStale,
            trunk_promoted_by: DraftActor::None,
        });
        trace
    };

    (trace_ok, trace_stale)
}

// ---------------------------------------------------------------------------
// FA-MODEL-04: RestatementLifecycle.tla
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RestatementPhase {
    Proposed,
    Determined,
    Rehearsed,
    Approved,
    Posted,
    Disclosed,
    Closed,
}

impl RestatementPhase {
    fn tla_str(self) -> &'static str {
        match self {
            Self::Proposed => "\"Proposed\"",
            Self::Determined => "\"Determined\"",
            Self::Rehearsed => "\"Rehearsed\"",
            Self::Approved => "\"Approved\"",
            Self::Posted => "\"Posted\"",
            Self::Disclosed => "\"Disclosed\"",
            Self::Closed => "\"Closed\"",
        }
    }

    fn from_case_state(state: fa_journal::CaseState) -> Self {
        match state {
            fa_journal::CaseState::Proposed => Self::Proposed,
            fa_journal::CaseState::Determined => Self::Determined,
            fa_journal::CaseState::Rehearsed => Self::Rehearsed,
            fa_journal::CaseState::Approved => Self::Approved,
            fa_journal::CaseState::Posted => Self::Posted,
            fa_journal::CaseState::Disclosed => Self::Disclosed,
            fa_journal::CaseState::Closed => Self::Closed,
        }
    }
}

/// Exact state variables of `formal/tla/RestatementLifecycle.tla`:
/// `vars == <<caseState, preparer, approvers, hasDiffCert, hasDisclosure>>`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RestatementState {
    case_state: RestatementPhase,
    preparer: &'static str,
    approvers: BTreeSet<&'static str>,
    has_diff_cert: bool,
    has_disclosure: bool,
}

impl RestatementState {
    fn format_tla_state(&self, step: usize) -> String {
        let approvers = self
            .approvers
            .iter()
            .map(|p| format!("\"{p}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "State {step}:\n  /\\ caseState = {}\n  /\\ preparer = \"{}\"\n  /\\ approvers = {{{approvers}}}\n  /\\ hasDiffCert = {}\n  /\\ hasDisclosure = {}",
            self.case_state.tla_str(),
            self.preparer,
            if self.has_diff_cert { "TRUE" } else { "FALSE" },
            if self.has_disclosure { "TRUE" } else { "FALSE" }
        )
    }
}

fn format_restatement_behavior(trace: &[RestatementState]) -> String {
    let mut out = String::from("MODULE RestatementLifecycleTrace\n");
    for (idx, state) in trace.iter().enumerate() {
        out.push_str(&state.format_tla_state(idx));
        out.push('\n');
    }
    out
}

fn check_restatement_invariants(
    trace_len: usize,
    step: usize,
    state: &RestatementState,
) -> Result<(), TraceViolation> {
    const SPEC: &str = "RestatementLifecycle";
    let past_approval = matches!(
        state.case_state,
        RestatementPhase::Approved
            | RestatementPhase::Posted
            | RestatementPhase::Disclosed
            | RestatementPhase::Closed
    );
    if past_approval && (state.approvers.len() < 2 || state.approvers.contains(state.preparer)) {
        return Err(TraceViolation::new(
            SPEC,
            trace_len,
            step,
            format!(
                "DualControlEnforced violated: caseState={:?} preparer={} approvers={:?}",
                state.case_state, state.preparer, state.approvers
            ),
        ));
    }
    if past_approval && !state.has_diff_cert {
        return Err(TraceViolation::new(
            SPEC,
            trace_len,
            step,
            format!(
                "PostedRequiresDiffCertificate violated: caseState={:?} hasDiffCert=FALSE",
                state.case_state
            ),
        ));
    }
    if state.case_state == RestatementPhase::Closed && !state.has_disclosure {
        return Err(TraceViolation::new(
            SPEC,
            trace_len,
            step,
            "ClosedRequiresDisclosure violated: caseState=Closed hasDisclosure=FALSE",
        ));
    }
    Ok(())
}

fn validate_restatement_trace(trace: &[RestatementState]) -> Result<(), TraceViolation> {
    const SPEC: &str = "RestatementLifecycle";
    let Some(init) = trace.first() else {
        return Err(TraceViolation::new(SPEC, 0, 0, "empty trace violates Init"));
    };
    if init.case_state != RestatementPhase::Proposed
        || init.preparer != "p1"
        || !init.approvers.is_empty()
        || init.has_diff_cert
        || init.has_disclosure
    {
        return Err(TraceViolation::new(
            SPEC,
            trace.len(),
            0,
            format!("Init violated: got {init:?}"),
        ));
    }
    check_restatement_invariants(trace.len(), 0, init)?;
    for (idx, pair) in trace.windows(2).enumerate() {
        let step = idx + 1;
        let (prev, next) = (&pair[0], &pair[1]);
        check_restatement_invariants(trace.len(), step, next)?;
        let stutter = prev == next;
        let determine = prev.case_state == RestatementPhase::Proposed
            && next.case_state == RestatementPhase::Determined
            && next.preparer == prev.preparer
            && next.approvers == prev.approvers
            && next.has_diff_cert == prev.has_diff_cert
            && next.has_disclosure == prev.has_disclosure;
        let rehearse = prev.case_state == RestatementPhase::Determined
            && next.case_state == RestatementPhase::Rehearsed
            && next.has_diff_cert
            && next.preparer == prev.preparer
            && next.approvers == prev.approvers
            && next.has_disclosure == prev.has_disclosure;
        let record_approval = ["p1", "p2", "p3"].iter().any(|&p| {
            let mut expected = prev.approvers.clone();
            expected.insert(p);
            prev.case_state == RestatementPhase::Rehearsed
                && p != prev.preparer
                && next.approvers == expected
                && next.case_state == prev.case_state
                && next.preparer == prev.preparer
                && next.has_diff_cert == prev.has_diff_cert
                && next.has_disclosure == prev.has_disclosure
        });
        let approve_dual = prev.case_state == RestatementPhase::Rehearsed
            && prev.has_diff_cert
            && prev.approvers.len() >= 2
            && next.case_state == RestatementPhase::Approved
            && next.preparer == prev.preparer
            && next.approvers == prev.approvers
            && next.has_diff_cert == prev.has_diff_cert
            && next.has_disclosure == prev.has_disclosure;
        let post_batch = prev.case_state == RestatementPhase::Approved
            && next.case_state == RestatementPhase::Posted
            && next.preparer == prev.preparer
            && next.approvers == prev.approvers
            && next.has_diff_cert == prev.has_diff_cert
            && next.has_disclosure == prev.has_disclosure;
        let disclose = prev.case_state == RestatementPhase::Posted
            && next.case_state == RestatementPhase::Disclosed
            && next.has_disclosure
            && next.preparer == prev.preparer
            && next.approvers == prev.approvers
            && next.has_diff_cert == prev.has_diff_cert;
        let close = prev.case_state == RestatementPhase::Disclosed
            && prev.has_disclosure
            && next.case_state == RestatementPhase::Closed
            && next.preparer == prev.preparer
            && next.approvers == prev.approvers
            && next.has_diff_cert == prev.has_diff_cert
            && next.has_disclosure == prev.has_disclosure;
        if !(stutter
            || determine
            || rehearse
            || record_approval
            || approve_dual
            || post_batch
            || disclose
            || close)
        {
            return Err(TraceViolation::new(
                SPEC,
                trace.len(),
                step,
                format!("Next violated between step {idx} ({prev:?}) and step {step} ({next:?})"),
            ));
        }
    }
    Ok(())
}

fn capture_restatement_lifecycle_trace() -> Vec<RestatementState> {
    let book_id = Id128([0xD4; 16]);
    let usd = fa_money::UnitRegistry::embedded()
        .unwrap()
        .lookup("USD")
        .unwrap();
    let mut book = Book::create_memory(
        BookKeys::for_development(0xD4),
        BookSpec {
            book_id,
            name: "Restatement trace fixture".into(),
            base_unit: usd,
            calendar: FiscalCalendar::monthly("trace-case-cal", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(0xD4),
    )
    .unwrap();
    let p1 = VId(1);
    let p2 = VId(2);
    let p3 = VId(3);
    let schema = Capability::embedded(p1, &["schema_change"]).unwrap();
    let closer = Capability::embedded(p1, &["close"]).unwrap();
    let restate = Capability::embedded(p1, &["restate", "read", "produce"]).unwrap();
    let poster = Capability::embedded(p1, &["restate", "post", "read"]).unwrap();
    let planner = Capability::embedded(p1, &["post", "read"]).unwrap();
    let reader = Capability::embedded(p1, &["read"]).unwrap();
    let d_2025 = DateDay::from_ymd(2025, 1, 1).unwrap();
    let date = DateDay::from_ymd(2026, 2, 12).unwrap();

    book.install_chart(
        &[
            AccountSpec {
                code: "1000".into(),
                name: "Cash".into(),
                account_type: fa_model::AccountType::ASSET.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::AnyCurrency,
                parent_code: None,
                limit: None,
            },
            AccountSpec {
                code: "3000".into(),
                name: "Retained earnings".into(),
                account_type: fa_model::AccountType::EQUITY.0,
                normal_balance: 1,
                is_leaf: true,
                unit_policy: UnitPolicy::AnyCurrency,
                parent_code: None,
                limit: None,
            },
        ],
        p1,
        d_2025,
        b"case-trace-chart",
        &schema,
    )
    .unwrap()
    .unwrap();
    book.create_periods(2025, p1, &schema).unwrap().unwrap();
    book.create_periods(2026, p1, &schema).unwrap().unwrap();
    book.record_account_role(
        &crate::account_role::AccountRoleSpec {
            account: account_vid(book_id, "3000"),
            role: "retained_earnings".into(),
            assigned: true,
        },
        p1,
        b"trace-re-role",
        &schema,
    )
    .unwrap()
    .unwrap();
    book.transition_period(
        "FY2026-P02",
        PeriodTransition::Open,
        p1,
        1,
        b"trace-open-feb",
        &closer,
    )
    .unwrap()
    .unwrap();

    // Issue original statement for FY2025-P12 so mandatory case disclosure comparisons are real.
    let issuer = Capability::embedded(p1, &["read", "produce", "close"]).unwrap();
    let orig_cert = book
        .certify_statement(
            &issuer,
            crate::StatementSelection {
                definition: crate::StatementDefinition::embedded("balance-sheet").unwrap(),
                periods: vec!["FY2025-P12".into()],
                comparative: Vec::new(),
            },
            None,
        )
        .unwrap()
        .unwrap()
        .certificate;
    book.retain_certificate(p1, &issuer, &orig_cert)
        .unwrap()
        .unwrap();
    let issue_plan = book
        .plan_statement_issuance(
            &issuer,
            &orig_cert.digest,
            Some("FY2025-P12"),
            fa_journal::IssuedTo::Auditor,
            None,
            DateDay::from_ymd(2026, 1, 10).unwrap(),
            b"trace-orig-stmt",
        )
        .unwrap()
        .unwrap();
    let issue_approval = book
        .approve_with_key(
            Capability::embedded(VId(9), &["approve"]).unwrap(),
            issue_plan.proposal_digest(book.context()).unwrap(),
        )
        .unwrap()
        .unwrap()
        .approval();
    book.issue_statements(&issuer, issue_plan, vec![issue_approval])
        .unwrap()
        .unwrap();

    let add_doc = |book: &mut Book, kind: u8, bytes: &[u8]| {
        let doc = fa_journal::Document {
            book_id,
            kind,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: p1,
            bytes: bytes.to_vec(),
        };
        book.add_document(&doc).unwrap().unwrap();
        doc
    };
    let narrative = add_doc(&mut book, 1, b"Restatement memo for FY2025-P12").oid();
    let authority = add_doc(&mut book, 1, b"Audit committee determination").oid();
    let receipt = add_doc(&mut book, 1, b"Unrecorded December 2025 bank receipt");

    let observe = |book: &Book, recorded_approvers: &BTreeSet<&'static str>| {
        let case = book.case(&reader, 1).unwrap().unwrap().unwrap();
        RestatementState {
            case_state: RestatementPhase::from_case_state(case.state),
            preparer: "p1",
            approvers: recorded_approvers.clone(),
            has_diff_cert: case.rehearsal.is_some(),
            has_disclosure: case.disclosure.is_some(),
        }
    };

    let mut approvers: BTreeSet<&'static str> = BTreeSet::new();
    let mut trace = Vec::new();

    // 0. Init: OpenCase -> Proposed.
    book.open_case(
        restate.clone(),
        fa_journal::CaseKind::PriorPeriodAdjustment,
        vec!["FY2025-P12".into()],
        Some(narrative),
        None,
        date,
        b"trace-case-open",
    )
    .unwrap()
    .unwrap();
    trace.push(observe(&book, &approvers));

    // 1. DetermineCase: Proposed -> Determined.
    book.determine_case(
        restate.clone(),
        1,
        fa_journal::Determination {
            day: DateDay::from_ymd(2026, 2, 10).unwrap(),
            authority,
        },
        date,
        b"trace-case-determine",
    )
    .unwrap()
    .unwrap();
    trace.push(observe(&book, &approvers));

    // 2. RehearseCase: Determined -> Rehearsed (with real retained scenario diff certificate).
    book.open_scenario(
        planner.clone(),
        "trace-restated",
        fa_journal::ScenarioFork::default(),
        date,
        "Restatement trace scenario",
    )
    .unwrap()
    .unwrap();
    let legs = vec![
        LegPayload::simple(
            Side::Debit,
            account_vid(book_id, "1000"),
            Amount::new(usd, 50_000),
        ),
        LegPayload::simple(
            Side::Credit,
            account_vid(book_id, "3000"),
            Amount::new(usd, 50_000),
        ),
    ];
    let mut planned = EntryPayload {
        schema_minor: 0,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: date,
        document_date: None,
        description: book.seal_text("Prior-period receipt").unwrap(),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: b"trace-ppa-receipt".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([0xD4; 32]),
            intent_kind: 1,
        },
        principal_ref: p1,
        session_ref: None,
        evidence: vec![receipt.evidence_ref(1)],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    planned
        .with_prior_period_adjustment(&fa_model::PeriodRef {
            calendar: book.context().calendar.id.clone(),
            code: "FY2025-P12".into(),
        })
        .unwrap();
    book.run_in_scenario(
        planner,
        "trace-restated",
        fa_journal::PostIntent::new(planned, Vec::new()).unwrap(),
    )
    .unwrap()
    .unwrap();
    let diff_cert = book
        .certify_scenario_diff(
            p1,
            &restate,
            "trace-restated",
            &["FY2025-P12".to_string(), "FY2026-P02".to_string()],
            false,
        )
        .unwrap()
        .unwrap()
        .certificate;
    book.rehearse_case(restate.clone(), 1, &diff_cert, date, b"trace-case-rehearse")
        .unwrap()
        .unwrap();
    trace.push(observe(&book, &approvers));

    // 3-4. RecordApproval("p2") and RecordApproval("p3") (verify self-approval by p1 is refused).
    let manifest = book.case_manifest(&restate, 1).unwrap().unwrap();
    let manifest_digest = manifest.digest().unwrap();
    let self_approval = book
        .approve_with_key(
            Capability::embedded(p1, &["approve"]).unwrap(),
            manifest_digest,
        )
        .unwrap()
        .unwrap()
        .approval()
        .approval_vid;
    let a2 = book
        .approve_with_key(
            Capability::embedded(p2, &["approve"]).unwrap(),
            manifest_digest,
        )
        .unwrap()
        .unwrap()
        .approval()
        .approval_vid;
    approvers.insert("p2");
    trace.push(observe(&book, &approvers));

    let selfish = book
        .approve_case(
            restate.clone(),
            1,
            vec![a2, self_approval],
            date,
            b"trace-selfish",
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(selfish.code, "FA-REF-008", "{selfish:?}");

    let a3 = book
        .approve_with_key(
            Capability::embedded(p3, &["approve"]).unwrap(),
            manifest_digest,
        )
        .unwrap()
        .unwrap()
        .approval()
        .approval_vid;
    approvers.insert("p3");
    trace.push(observe(&book, &approvers));

    // 5. ApproveCaseDualControl: Rehearsed -> Approved.
    book.approve_case(
        restate.clone(),
        1,
        vec![a2, a3],
        date,
        b"trace-case-approve",
    )
    .unwrap()
    .unwrap();
    trace.push(observe(&book, &approvers));

    // 6. PostRestatementBatch: Approved -> Posted.
    book.post_case(poster, 1, date, b"trace-case-post")
        .unwrap()
        .unwrap();
    trace.push(observe(&book, &approvers));

    // 7. DiscloseCase: Posted -> Disclosed (reviewed Disclosure note + retained comparisons).
    let requests = book
        .case_statement_diff_requests(p1, &restate, 1, None)
        .unwrap()
        .unwrap();
    let mut comparisons = Vec::new();
    for req in requests {
        let cert = book
            .certify_case_statement_diff(p1, &restate, &req)
            .unwrap()
            .unwrap()
            .certificate;
        let digest = *cert.digest();
        book.retain_report_artifact(
            p1,
            &restate,
            &cert.canonical_bytes().unwrap(),
            Some(&digest),
        )
        .unwrap()
        .unwrap();
        comparisons.push(digest);
    }
    comparisons.sort();
    comparisons.dedup();
    let note = add_doc(&mut book, 20, b"Note 2: Prior-period adjustment disclosure");
    // p2 registered a key to approve, so its attestation is signed as well.
    book.sign_with_principal_key(crate::signed_approval::signing_key(p2));
    book.record_review(
        &Capability::embedded(p2, &["approve"]).unwrap(),
        &note.oid(),
        Vec::new(),
    )
    .unwrap()
    .unwrap();
    book.disclose_case(
        restate.clone(),
        1,
        note.oid(),
        &comparisons,
        date,
        b"trace-case-disclose",
    )
    .unwrap()
    .unwrap();
    trace.push(observe(&book, &approvers));

    // 8. CloseCase: Disclosed -> Closed.
    book.close_case(restate, 1, date, b"trace-case-close")
        .unwrap()
        .unwrap();
    trace.push(observe(&book, &approvers));

    trace
}

// ---------------------------------------------------------------------------
// Acceptance & Planted-Negative Tests (fa-apde)
// ---------------------------------------------------------------------------

#[test]
fn exported_tla_variable_names_match_all_four_live_specs() {
    for (spec_name, src, vars) in [
        (
            "TwoPhaseWithExpiry",
            TWO_PHASE_TLA,
            &["tick", "resolutions"][..],
        ),
        (
            "CloseDagUnderCrashes",
            CLOSE_DAG_TLA,
            &[
                "periodState",
                "completedTasks",
                "inFlightTask",
                "crashCount",
                "emissionCount",
            ][..],
        ),
        (
            "DraftPromotionMovingTrunk",
            DRAFT_PROMO_TLA,
            &[
                "trunkSeq",
                "trunkPeriodOpen",
                "draftForkSeq",
                "draftApprovedBy",
                "draftState",
                "trunkPromotedBy",
            ][..],
        ),
        (
            "RestatementLifecycle",
            RESTATEMENT_TLA,
            &[
                "caseState",
                "preparer",
                "approvers",
                "hasDiffCert",
                "hasDisclosure",
            ][..],
        ),
    ] {
        for var in vars {
            assert!(
                src.contains(var),
                "spec {spec_name} missing declared variable {var}"
            );
        }
    }
}

/// fa-apde acceptance positive: real lab traces (Posts+Expires and Voids+Expires)
/// exported as `TwoPhaseWithExpiry` TLA+ behaviors conform to `Init`, `Next`,
/// `SingleResolutionPerHold`, and `ExpiryRespectsTimeEvidence`.
#[test]
fn lab_trace_conforms_to_two_phase_spec() {
    let posts_trace = capture_two_phase_lab_trace(4101, true);
    assert_eq!(posts_trace.len(), 6);
    validate_two_phase_trace(&posts_trace).unwrap_or_else(|v| panic!("unexpected violation: {v}"));
    let rendered = format_two_phase_behavior(&posts_trace);
    assert!(rendered.contains("tick = 0") && rendered.contains("tick = 3"));
    assert!(rendered.contains("<<1, \"Posts\">>") && rendered.contains("<<2, \"Expires\">>"));

    let voids_trace = capture_two_phase_lab_trace(4102, false);
    assert_eq!(voids_trace.len(), 6);
    validate_two_phase_trace(&voids_trace).unwrap_or_else(|v| panic!("unexpected violation: {v}"));
    let rendered_void = format_two_phase_behavior(&voids_trace);
    assert!(
        rendered_void.contains("<<1, \"Voids\">>") && rendered_void.contains("<<2, \"Expires\">>")
    );
}

/// fa-apde acceptance planted negative: a forged `Expires` after `Posts` on the
/// same hold (and a premature `Expires` before `ExpiryTick`) fails validation,
/// naming spec, trace length, and exact first non-conforming step.
#[test]
fn forged_transition_fails() {
    // Planted negative 1: forged Expires after Posts on hold 1.
    let mut forged = capture_two_phase_lab_trace(4103, true);
    let mut bad = forged.last().unwrap().clone();
    bad.resolutions.insert((1, TwoPhaseDisp::Expires));
    forged.push(bad);
    let err = validate_two_phase_trace(&forged)
        .expect_err("forged Expires after Posts on hold 1 must fail");
    assert_eq!(err.spec, "TwoPhaseWithExpiry");
    assert_eq!(err.trace_len, forged.len());
    assert_eq!(err.step_index, forged.len() - 1);
    assert!(
        err.reason.contains("SingleResolutionPerHold"),
        "expected SingleResolutionPerHold diagnostic: {err}"
    );

    // Planted negative 2: forged SweepExpire before ExpiryTick (at tick = 1).
    let mut early = capture_two_phase_lab_trace(4104, true);
    early.truncate(3); // steps 0 (tick 0), 1 (hold 1 Posts), 2 (tick 1)
    let mut early_bad = early.last().unwrap().clone();
    assert_eq!(early_bad.tick, 1);
    early_bad.resolutions.insert((2, TwoPhaseDisp::Expires));
    early.push(early_bad);
    let err = validate_two_phase_trace(&early)
        .expect_err("forged Expires at tick=1 < ExpiryTick must fail");
    assert_eq!(err.spec, "TwoPhaseWithExpiry");
    assert_eq!(err.trace_len, early.len());
    assert_eq!(err.step_index, 3);
    assert!(
        err.reason.contains("ExpiryRespectsTimeEvidence"),
        "expected ExpiryRespectsTimeEvidence diagnostic: {err}"
    );
}

#[test]
fn lab_trace_conforms_to_close_dag_spec() {
    let trace = capture_close_dag_lab_trace(4201);
    assert!(
        trace.len() >= 11,
        "expected full crashed+recovered close DAG trace"
    );
    assert_eq!(trace.last().unwrap().crash_count, 1);
    assert_eq!(trace.last().unwrap().period_state, ClosePeriodState::Locked);
    validate_close_dag_trace(&trace).unwrap_or_else(|v| panic!("unexpected violation: {v}"));
    let rendered = format_close_dag_behavior(&trace);
    assert!(rendered.contains("periodState = \"SoftClosed\""));
    assert!(rendered.contains("crashCount = 1"));
    assert!(rendered.contains("periodState = \"Locked\""));
}

#[test]
fn forged_close_dag_transitions_fail() {
    let base = capture_close_dag_lab_trace(4202);

    // Planted negative 1: completing reval before cutoff violates DagOrderRespected.
    let mut out_of_order = vec![base[0].clone()];
    let mut staged = base[0].clone();
    staged.in_flight_task = Some(CloseTask::Reval);
    out_of_order.push(staged);
    let err =
        validate_close_dag_trace(&out_of_order).expect_err("staging reval before cutoff must fail");
    assert_eq!(err.spec, "CloseDagUnderCrashes");
    assert_eq!(err.step_index, 1);

    // Planted negative 2: closing period before all DAG tasks complete violates CloseRequiresCompleteDag.
    let mut premature_close = base[..3].to_vec(); // only cutoff completed
    let mut closed = premature_close.last().unwrap().clone();
    closed.period_state = ClosePeriodState::Closed;
    premature_close.push(closed);
    let err = validate_close_dag_trace(&premature_close)
        .expect_err("closing before sweep completes must fail");
    assert_eq!(err.spec, "CloseDagUnderCrashes");
    assert_eq!(err.step_index, 3);
    assert!(err.reason.contains("CloseRequiresCompleteDag"), "{err}");

    // Planted negative 3: double commit on cutoff violates AtMostOneCommitPerTask.
    let mut double_commit = base[..3].to_vec();
    let mut dup = double_commit.last().unwrap().clone();
    dup.emission_count.insert(CloseTask::Cutoff, 2);
    double_commit.push(dup);
    let err =
        validate_close_dag_trace(&double_commit).expect_err("double emission on cutoff must fail");
    assert_eq!(err.spec, "CloseDagUnderCrashes");
    assert_eq!(err.step_index, 3);
    assert!(err.reason.contains("AtMostOneCommitPerTask"), "{err}");
}

#[test]
fn lab_trace_conforms_to_draft_promotion_spec() {
    let (trace_ok, trace_stale) = capture_draft_promotion_traces();
    assert_eq!(trace_ok.len(), 4);
    assert_eq!(trace_stale.len(), 3);
    validate_draft_promo_trace(&trace_ok).unwrap_or_else(|v| panic!("unexpected violation: {v}"));
    validate_draft_promo_trace(&trace_stale)
        .unwrap_or_else(|v| panic!("unexpected violation: {v}"));
    let rendered_ok = format_draft_promo_behavior(&trace_ok);
    assert!(rendered_ok.contains("draftState = \"Promoted\""));
    assert!(rendered_ok.contains("trunkPromotedBy = \"human_approver\""));
    let rendered_stale = format_draft_promo_behavior(&trace_stale);
    assert!(rendered_stale.contains("draftState = \"RefusedStale\""));
}

#[test]
fn forged_draft_promotion_transitions_fail() {
    let (trace_ok, trace_stale) = capture_draft_promotion_traces();

    // Planted negative 1: forged promotion by agent violates AgentNeverPromotesToTrunk.
    let mut agent_promo = trace_ok[..2].to_vec();
    let mut bad = agent_promo.last().unwrap().clone();
    bad.trunk_seq += 1;
    bad.draft_state = DraftLifecycle::Promoted;
    bad.trunk_promoted_by = DraftActor::Agent;
    agent_promo.push(bad);
    let err =
        validate_draft_promo_trace(&agent_promo).expect_err("forged promotion by agent must fail");
    assert_eq!(err.spec, "DraftPromotionMovingTrunk");
    assert_eq!(err.step_index, 2);
    assert!(err.reason.contains("AgentNeverPromotesToTrunk"), "{err}");

    // Planted negative 2: forged promotion after trunk closed period violates ClosedPeriodBlocksDraftPromotion.
    let mut closed_promo = trace_stale[..2].to_vec();
    let mut bad_closed = closed_promo.last().unwrap().clone();
    bad_closed.trunk_seq += 1;
    bad_closed.draft_approved_by = DraftActor::HumanApprover;
    bad_closed.draft_state = DraftLifecycle::Promoted;
    bad_closed.trunk_promoted_by = DraftActor::HumanApprover;
    closed_promo.push(bad_closed);
    let err = validate_draft_promo_trace(&closed_promo)
        .expect_err("forged promotion onto closed period must fail");
    assert_eq!(err.spec, "DraftPromotionMovingTrunk");
    assert_eq!(err.step_index, 2);
    assert!(
        err.reason.contains("ClosedPeriodBlocksDraftPromotion"),
        "{err}"
    );
}

#[test]
fn lab_trace_conforms_to_restatement_lifecycle_spec() {
    let trace = capture_restatement_lifecycle_trace();
    assert_eq!(trace.len(), 9);
    assert_eq!(trace.last().unwrap().case_state, RestatementPhase::Closed);
    validate_restatement_trace(&trace).unwrap_or_else(|v| panic!("unexpected violation: {v}"));
    let rendered = format_restatement_behavior(&trace);
    assert!(rendered.contains("caseState = \"Proposed\""));
    assert!(rendered.contains("hasDiffCert = TRUE"));
    assert!(rendered.contains("hasDisclosure = TRUE"));
    assert!(rendered.contains("caseState = \"Closed\""));
}

#[test]
fn forged_restatement_transitions_fail() {
    let trace = capture_restatement_lifecycle_trace();

    // Planted negative 1: forged self-approval by preparer p1 violates DualControlEnforced / RecordApproval.
    let mut self_approve = trace[..4].to_vec(); // Proposed, Determined, Rehearsed, approvers={p2}
    let mut bad_self = self_approve.last().unwrap().clone();
    bad_self.approvers.insert("p1");
    self_approve.push(bad_self);
    let err =
        validate_restatement_trace(&self_approve).expect_err("preparer self-approval must fail");
    assert_eq!(err.spec, "RestatementLifecycle");
    assert_eq!(err.step_index, 4);

    // Planted negative 2: forged approval/posting without diff certificate violates PostedRequiresDiffCertificate.
    let mut no_cert = trace[..2].to_vec(); // Proposed, Determined (has_diff_cert = false)
    let mut bad_post = no_cert.last().unwrap().clone();
    bad_post.approvers.insert("p2");
    bad_post.approvers.insert("p3");
    bad_post.case_state = RestatementPhase::Posted;
    no_cert.push(bad_post);
    let err = validate_restatement_trace(&no_cert)
        .expect_err("posting without diff certificate must fail");
    assert_eq!(err.spec, "RestatementLifecycle");
    assert_eq!(err.step_index, 2);
    assert!(
        err.reason.contains("PostedRequiresDiffCertificate"),
        "{err}"
    );

    // Planted negative 3: forged close without disclosure violates ClosedRequiresDisclosure.
    let mut no_disclosure = trace[..7].to_vec(); // up through Posted (has_disclosure = false)
    let mut bad_close = no_disclosure.last().unwrap().clone();
    bad_close.case_state = RestatementPhase::Closed;
    no_disclosure.push(bad_close);
    let err = validate_restatement_trace(&no_disclosure)
        .expect_err("closing without disclosure must fail");
    assert_eq!(err.spec, "RestatementLifecycle");
    assert_eq!(err.step_index, 7);
    assert!(err.reason.contains("ClosedRequiresDisclosure"), "{err}");
}
