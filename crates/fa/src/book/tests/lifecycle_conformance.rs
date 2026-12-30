//! Exhaustive short-sequence kernel conformance for `KernelCoreModel`
//! (`fa-r8zg.53` items 4 and 5).
//!
//! Walks every reachable short command sequence in breadth-first order without
//! merging equal model states, cloning the in-memory VFS at each branch so
//! every step executes one real kernel command against an independent book.
//! Compares every step's outcome (`Recorded` / `AlreadyRecorded` / `Refused`),
//! exact `FA-REF-xxx` catalog code, head `CommitSeq`, posted and pending
//! balances, and period state against `fa_reference::lifecycle::KernelCoreModel`,
//! while also enforcing the five model-free laws on every path:
//! 1. Every refusal exit class is registered in `registries/exit_codes.toml`.
//! 2. Every refusal leaves head, period state, and balances unchanged.
//! 3. Every recorded command repeated immediately with the same explicit key
//!    returns `AlreadyRecorded` naming the same record and leaves head unchanged
//!    (and unkeyed period commands using the new period version refuse with
//!    `FA-REF-040` and leave head unchanged).
//! 4. Repeated late with the same explicit key it does the same, and when the
//!    earlier posting was reversed or replaced since, lineage reflects it.
//! 5. `verify book` checks (`verify_periods`, `verify_projections`,
//!    `verify_availability`, `verify_registers`, `verify_open_items`,
//!    `verify_document_claims`) pass at the end of every path.

use super::*;
use fa_journal::{
    Approved, Capability, Document, PostRequest, Posted, TransitionPlan, Transitioned,
};
use fa_model::{
    ApprovalRef, ControlPayload, Disposition, EntryClass, EntryOrigin, EntryPayload, EntryRef,
    Id128, LegPayload, Oid, Pending, Supersession, SupersessionKind, account_vid, period_vid,
};
use fa_money::{Amount, Side, UnitId};
use fa_notary::SigningKey;
use fa_reference::lifecycle::{
    CORE_REFUSAL_IDS, CoreCommand, CorePeriod, CoreState, KernelCoreModel, LifecycleModel, Person,
    StepOutcome,
};
use fa_time::{DateDay, PeriodState, PeriodTransition};
use fgdb::MemVfs;
use fgdb_types::{CommitSeq, VId};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::pin::Pin;
use std::time::{Duration, Instant};

const BOOK_DIR: &str = "./lc-book";
const PERIOD_CODE: &str = "FY2026-P03";
const REASON_CODE: u16 = 1;
const DEFAULT_CONFORMANCE_DEPTH: usize = 4;
const DEFAULT_TIME_BUDGET_SECS: u64 = 120;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DriverMode {
    Honest,
    /// Planted test-driver defect (`fa-r8zg.53`): lies and reports a refused
    /// `SoftClosed` reopen (`FA-REF-012`) as `Recorded`. Lives strictly inside
    /// the test harness; no switch exists in `fa-journal` or `fa-policy`.
    PlantedRefusedReopenAsRecorded,
}

#[derive(Clone)]
struct KernelBranch {
    vfs: MemVfs,
    model: CoreState,
    path: Vec<CoreCommand>,
    head: CommitSeq,
    /// Primary `Original` entry (`E0`), if posted.
    primary_entry: Option<EntryRef>,
    /// Standalone `Reversal` of `E0` (`R0`), if reversed by `Reverse`.
    primary_reversal: Option<EntryRef>,
    /// Primary `Pending` hold (`H0`), if created.
    primary_hold: Option<EntryRef>,
    /// Active planned reopen for `model.period_closer`, cleared on any period transition.
    reopen_plan: Option<TransitionPlan>,
    reopen_approval_a: Option<ApprovalRef>,
    reopen_approval_b: Option<ApprovalRef>,
    /// Recorded record identities for late-retry verification (`fa-r8zg.53` item 5).
    recorded_ids: BTreeMap<CoreCommand, VId>,
}

#[derive(Clone, Debug)]
struct ConformanceMismatch {
    path: Vec<CoreCommand>,
    fa_commands: Vec<String>,
    model_outcome: StepOutcome,
    kernel_outcome: StepOutcome,
    detail: String,
}

#[derive(Clone, Debug)]
struct ConformanceSummary {
    max_depth: usize,
    completed_depth: usize,
    timed_out: bool,
    states_visited: usize,
    steps_executed: usize,
    verify_book_runs: usize,
    commands_never_recorded: Vec<&'static str>,
    refusal_ids_reached: BTreeSet<&'static str>,
    elapsed: Duration,
    mismatch: Option<ConformanceMismatch>,
}

impl ConformanceSummary {
    fn log_line(&self, model_name: &str, faults_caught: usize) -> String {
        format!(
            "conformance model={model_name} depth={}/{} timed_out={} states={} steps={} verify_book_runs={} never_recorded={:?} refusals_reached={:?} faults_caught={} seconds={:.3}",
            self.completed_depth,
            self.max_depth,
            self.timed_out,
            self.states_visited,
            self.steps_executed,
            self.verify_book_runs,
            self.commands_never_recorded,
            self.refusal_ids_reached,
            faults_caught,
            self.elapsed.as_secs_f64(),
        )
    }
}

struct HarnessConfig {
    book_id: Id128,
    keys: BookKeys,
    usd: UnitId,
    day: DateDay,
    doc: Document,
    key_a: SigningKey,
    key_b: SigningKey,
    listed_exits: BTreeSet<u8>,
}

impl HarnessConfig {
    fn principal_vid(p: Person) -> VId {
        match p {
            Person::A => VId(1),
            Person::B => VId(2),
        }
    }

    fn person_label(p: Person) -> &'static str {
        match p {
            Person::A => "A",
            Person::B => "B",
        }
    }

    fn signing_key(&self, p: Person) -> &SigningKey {
        match p {
            Person::A => &self.key_a,
            Person::B => &self.key_b,
        }
    }

    fn capability(p: Person) -> Capability {
        Capability::embedded(
            Self::principal_vid(p),
            &[
                "post", "close", "reopen", "approve", "read", "verify", "maintain",
            ],
        )
        .expect("embedded human capability")
    }

    fn missing_entry_ref() -> EntryRef {
        EntryRef {
            vid: VId(0xDEAD_BEEF_0001),
            entry_digest: [0xEE; 32],
        }
    }

    fn missing_reversal_ref() -> EntryRef {
        EntryRef {
            vid: VId(0xDEAD_BEEF_0002),
            entry_digest: [0xDD; 32],
        }
    }

    fn missing_hold_ref() -> EntryRef {
        EntryRef {
            vid: VId(0xDEAD_BEEF_0003),
            entry_digest: [0xCC; 32],
        }
    }
}

fn render_fa_command(cmd: CoreCommand) -> String {
    let who = HarnessConfig::person_label(cmd.actor());
    match cmd {
        CoreCommand::Post(_) => format!(
            "fa post --principal {who} --key lc-post --date 2026-03-15 --debit 6000:1.00USD --credit 1000:1.00USD"
        ),
        CoreCommand::Hold(_) => format!(
            "fa post --principal {who} --class Pending --key lc-hold --date 2026-03-15 --debit 6000:0.50USD --credit 1000:0.50USD"
        ),
        CoreCommand::Settle(_) => format!(
            "fa post --principal {who} --class Resolution --disposition Posts --key lc-settle --date 2026-03-15 --debit 6000:0.50USD --credit 1000:0.50USD"
        ),
        CoreCommand::Void(_) => format!(
            "fa post --principal {who} --class Resolution --disposition Voids --key lc-void --date 2026-03-15"
        ),
        CoreCommand::Reverse(_) => format!(
            "fa reverse <primary-entry> --principal {who} --key lc-reverse --reason DataEntryError --date 2026-03-15"
        ),
        CoreCommand::Replace(_) => format!(
            "fa replace <primary-entry> --principal {who} --key lc-replace --reason DataEntryError --date 2026-03-15 --amount 1.20USD"
        ),
        CoreCommand::Undo(_) => format!(
            "fa reverse <primary-reversal> --principal {who} --key lc-undo --reason DataEntryError --date 2026-03-15"
        ),
        CoreCommand::SoftClose(_) => {
            format!("fa period soft-close {PERIOD_CODE} --principal {who}")
        }
        CoreCommand::Close(_) => {
            format!("fa period close {PERIOD_CODE} --principal {who} --reason Scheduled --yes")
        }
        CoreCommand::ApproveReopen(_) => {
            format!("fa approve --principal {who} --plan reopen-{PERIOD_CODE}.plan")
        }
        CoreCommand::Reopen(_) => format!(
            "fa period reopen {PERIOD_CODE} --to open --principal {who} --reason LateTransactions --yes"
        ),
    }
}

async fn clone_mem_vfs(src: &MemVfs, root: &Path) -> MemVfs {
    use asupersync::fs::Vfs;
    let dst = MemVfs::new().expect("allocate fresh MemVfs");
    let mut dirs = VecDeque::new();
    dirs.push_back(root.to_path_buf());
    while let Some(dir) = dirs.pop_front() {
        dst.create_dir_all(&dir).await.expect("create_dir_all");
        let mut entries = src.read_dir(&dir).await.expect("read_dir");
        while let Some(entry) = entries.next_entry().await.expect("next_entry") {
            let child = dir.join(entry.file_name());
            if src.metadata(&child).await.expect("metadata").is_dir() {
                dirs.push_back(child);
            } else {
                let bytes = src.read(&child).await.expect("read");
                dst.write(&child, &bytes).await.expect("write");
            }
        }
    }
    dst
}

fn period_state_to_core(state: PeriodState) -> CorePeriod {
    match state {
        PeriodState::Open => CorePeriod::Open,
        PeriodState::SoftClosed => CorePeriod::SoftClosed,
        PeriodState::Closed => CorePeriod::Closed,
        other => panic!("unexpected period state in conformance harness: {other:?}"),
    }
}

fn observe_period(book: &AsyncBook<MemVfs>) -> (CorePeriod, u64) {
    let pvid = period_vid(&book.context().calendar.id, PERIOD_CODE);
    let row = book
        .db
        .vertex(pvid)
        .expect("read period row")
        .expect("period FY2026-P03 must exist");
    let decoded = fa_journal::rows::PeriodRow::decode(&row).expect("decode period row");
    (period_state_to_core(decoded.state), decoded.created_at.0)
}

fn observe_balances(
    book: &AsyncBook<MemVfs>,
    cx: &PurposeContexts,
    cfg: &HarnessConfig,
) -> (i64, i64) {
    let fold = book.fold_period(cx, PERIOD_CODE).expect("fold_period");
    let cash = account_vid(cfg.book_id, "1000");
    let rent = account_vid(cfg.book_id, "6000");

    let mut rent_net: i128 = 0;
    let mut cash_net: i128 = 0;
    for cell in &fold.cells {
        if cell.key.account == rent {
            rent_net += cell.debits - cell.credits;
        } else if cell.key.account == cash {
            cash_net += cell.credits - cell.debits;
        }
    }
    assert_eq!(
        rent_net, cash_net,
        "double-entry conservation violated: rent_net={rent_net} != cash_net={cash_net}"
    );

    let mut pending_rent: i128 = 0;
    let mut pending_cash: i128 = 0;
    for cell in &fold.pending {
        if cell.key.account == rent {
            pending_rent += cell.debits - cell.credits;
        } else if cell.key.account == cash {
            pending_cash += cell.credits - cell.debits;
        }
    }
    assert_eq!(
        pending_rent, pending_cash,
        "pending conservation violated: pending_rent={pending_rent} != pending_cash={pending_cash}"
    );

    (
        i64::try_from(rent_net).expect("bounded posted balance"),
        i64::try_from(pending_rent).expect("bounded pending balance"),
    )
}

fn assert_verify_book_green(book: &AsyncBook<MemVfs>, cx: &PurposeContexts, path: &[CoreCommand]) {
    let periods = book.verify_periods(cx, None).expect("verify_periods");
    assert!(
        periods.is_green(),
        "verify_periods failed on {path:?}: {periods:?}"
    );

    let projections = book
        .verify_projections(cx, None)
        .expect("verify_projections");
    assert!(
        projections.is_green(),
        "verify_projections failed on {path:?}: {projections:?}"
    );

    let availability = book.verify_availability(cx).expect("verify_availability");
    assert!(
        availability.is_green(),
        "verify_availability failed on {path:?}: {availability:?}"
    );

    let registers = book
        .verify_registers(cx, PERIOD_CODE)
        .expect("verify_registers");
    assert!(
        registers.is_green(),
        "verify_registers failed on {path:?}: {registers:?}"
    );

    let open_items = book.verify_open_items(cx).expect("verify_open_items");
    assert!(
        open_items.is_green(),
        "verify_open_items failed on {path:?}: {open_items:?}"
    );

    let (_, claims) = book
        .verify_document_claims(cx)
        .unwrap_or_else(|err| panic!("verify_document_claims failed on {path:?}: {err:?}"));
    let _ = (
        claims.claims_verified,
        claims.total_places,
        claims.total_live_entries,
    );
}

#[allow(clippy::too_many_arguments)]
fn two_leg_request(
    book: &AsyncBook<MemVfs>,
    cx: &PurposeContexts,
    cfg: &HarnessConfig,
    actor: Person,
    class: EntryClass,
    key: &[u8],
    description: &str,
    amount_cents: i128,
    swap_sides: bool,
    supersession: Vec<Supersession>,
    pending: Option<Pending>,
) -> PostRequest {
    let principal = HarnessConfig::principal_vid(actor);
    let (rent_side, cash_side) = if swap_sides {
        (Side::Credit, Side::Debit)
    } else {
        (Side::Debit, Side::Credit)
    };
    let legs = vec![
        LegPayload::simple(
            rent_side,
            account_vid(cfg.book_id, "6000"),
            Amount::new(cfg.usd, amount_cents),
        ),
        LegPayload::simple(
            cash_side,
            account_vid(cfg.book_id, "1000"),
            Amount::new(cfg.usd, amount_cents),
        ),
    ];
    let proposal = EntryPayload {
        schema_minor: 0,
        book_id: cfg.book_id,
        branch_id: Id128::TRUNK,
        class,
        effective_date: cfg.day,
        document_date: None,
        description: book.seal_text(cx, description).expect("seal description"),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs).expect("fold unit totals"),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: key.to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([1; 32]),
            intent_kind: 1,
        },
        principal_ref: principal,
        session_ref: None,
        evidence: vec![cfg.doc.evidence_ref(1)],
        supersession,
        pending,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    PostRequest {
        proposal,
        approvals: Vec::new(),
        plan_certificate: None,
        capability: HarnessConfig::capability(actor),
    }
}

fn void_request(
    book: &AsyncBook<MemVfs>,
    cx: &PurposeContexts,
    cfg: &HarnessConfig,
    actor: Person,
    hold_ref: EntryRef,
) -> PostRequest {
    let principal = HarnessConfig::principal_vid(actor);
    let proposal = EntryPayload {
        schema_minor: 0,
        book_id: cfg.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::RESOLUTION,
        effective_date: cfg.day,
        document_date: None,
        description: book.seal_text(cx, "lc void").expect("seal description"),
        effective_period: None,
        unit_totals: Vec::new(),
        legs: Vec::new(),
        control: Some(ControlPayload::ReservationRelease),
        base_totals: None,
        idempotency_key: b"lc-void".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([1; 32]),
            intent_kind: 1,
        },
        principal_ref: principal,
        session_ref: None,
        evidence: vec![cfg.doc.evidence_ref(1)],
        supersession: Vec::new(),
        pending: Some(Pending {
            timeout_ns: None,
            resolution_of: Some(hold_ref),
            disposition: Some(Disposition::Voids),
        }),
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    PostRequest {
        proposal,
        approvals: Vec::new(),
        plan_certificate: None,
        capability: HarnessConfig::capability(actor),
    }
}

struct StepExecution {
    outcome: StepOutcome,
    refusal_exit: Option<u8>,
    recorded_vid: Option<VId>,
    new_primary_entry: Option<EntryRef>,
    new_primary_reversal: Option<EntryRef>,
    new_primary_hold: Option<EntryRef>,
    new_reopen_plan: Option<Option<TransitionPlan>>,
    new_reopen_approval: Option<(Person, ApprovalRef)>,
    clear_reopen_approvals: bool,
}

impl StepExecution {
    fn refused(refusal: fa_journal::Refusal) -> Self {
        Self {
            outcome: StepOutcome::Refused(refusal.code),
            refusal_exit: Some(refusal.exit),
            recorded_vid: None,
            new_primary_entry: None,
            new_primary_reversal: None,
            new_primary_hold: None,
            new_reopen_plan: None,
            new_reopen_approval: None,
            clear_reopen_approvals: false,
        }
    }
}

/// Execute one command on `book`, also verifying Law 3 (immediate retry with
/// the same explicit key returns `AlreadyRecorded` with the same record id and
/// leaves head unchanged) on every `Recorded` transition.
async fn execute_step(
    book: &mut AsyncBook<MemVfs>,
    cx: &PurposeContexts,
    cfg: &HarnessConfig,
    branch: &KernelBranch,
    cmd: CoreCommand,
    mode: DriverMode,
) -> StepExecution {
    let mut exec = match cmd {
        CoreCommand::Post(p) => {
            let req = two_leg_request(
                book,
                cx,
                cfg,
                p,
                EntryClass::ORIGINAL,
                b"lc-post",
                "lc post",
                100,
                false,
                Vec::new(),
                None,
            );
            match book.post(cx, req).await.expect("kernel post") {
                Ok(Posted::Committed { entry_ref, .. }) => {
                    let head_after = book.head(cx).expect("head");
                    let retry_req = two_leg_request(
                        book,
                        cx,
                        cfg,
                        p,
                        EntryClass::ORIGINAL,
                        b"lc-post",
                        "lc post",
                        100,
                        false,
                        Vec::new(),
                        None,
                    );
                    let retry = book
                        .post(cx, retry_req)
                        .await
                        .expect("retry post")
                        .expect("immediate retry must succeed");
                    assert!(
                        matches!(retry, Posted::AlreadyRecorded { entry_ref: r, .. } if r == entry_ref),
                        "immediate retry of Post({p:?}) must return AlreadyRecorded with same EntryRef: {retry:?}"
                    );
                    assert_eq!(book.head(cx).expect("head"), head_after, "retry moved head");
                    StepExecution {
                        outcome: StepOutcome::Recorded,
                        refusal_exit: None,
                        recorded_vid: Some(entry_ref.vid),
                        new_primary_entry: branch.primary_entry.is_none().then_some(entry_ref),
                        new_primary_reversal: None,
                        new_primary_hold: None,
                        new_reopen_plan: None,
                        new_reopen_approval: None,
                        clear_reopen_approvals: false,
                    }
                }
                Ok(Posted::AlreadyRecorded { entry_ref, .. }) => StepExecution {
                    outcome: StepOutcome::AlreadyRecorded,
                    refusal_exit: None,
                    recorded_vid: Some(entry_ref.vid),
                    new_primary_entry: None,
                    new_primary_reversal: None,
                    new_primary_hold: None,
                    new_reopen_plan: None,
                    new_reopen_approval: None,
                    clear_reopen_approvals: false,
                },
                Err(refusal) => StepExecution::refused(refusal),
            }
        }
        CoreCommand::Hold(p) => {
            let pending = Some(Pending {
                timeout_ns: None,
                resolution_of: None,
                disposition: None,
            });
            let req = two_leg_request(
                book,
                cx,
                cfg,
                p,
                EntryClass::PENDING,
                b"lc-hold",
                "lc hold",
                50,
                false,
                Vec::new(),
                pending.clone(),
            );
            match book.post(cx, req).await.expect("kernel hold") {
                Ok(Posted::Committed { entry_ref, .. }) => {
                    let head_after = book.head(cx).expect("head");
                    let retry_req = two_leg_request(
                        book,
                        cx,
                        cfg,
                        p,
                        EntryClass::PENDING,
                        b"lc-hold",
                        "lc hold",
                        50,
                        false,
                        Vec::new(),
                        pending,
                    );
                    let retry = book
                        .post(cx, retry_req)
                        .await
                        .expect("retry hold")
                        .expect("immediate retry must succeed");
                    assert!(
                        matches!(retry, Posted::AlreadyRecorded { entry_ref: r, .. } if r == entry_ref),
                        "immediate retry of Hold({p:?}) must return AlreadyRecorded: {retry:?}"
                    );
                    assert_eq!(book.head(cx).expect("head"), head_after, "retry moved head");
                    StepExecution {
                        outcome: StepOutcome::Recorded,
                        refusal_exit: None,
                        recorded_vid: Some(entry_ref.vid),
                        new_primary_entry: None,
                        new_primary_reversal: None,
                        new_primary_hold: branch.primary_hold.is_none().then_some(entry_ref),
                        new_reopen_plan: None,
                        new_reopen_approval: None,
                        clear_reopen_approvals: false,
                    }
                }
                Ok(Posted::AlreadyRecorded { entry_ref, .. }) => StepExecution {
                    outcome: StepOutcome::AlreadyRecorded,
                    refusal_exit: None,
                    recorded_vid: Some(entry_ref.vid),
                    new_primary_entry: None,
                    new_primary_reversal: None,
                    new_primary_hold: None,
                    new_reopen_plan: None,
                    new_reopen_approval: None,
                    clear_reopen_approvals: false,
                },
                Err(refusal) => StepExecution::refused(refusal),
            }
        }
        CoreCommand::Settle(p) => {
            let target = branch
                .primary_hold
                .unwrap_or_else(HarnessConfig::missing_hold_ref);
            let pending = Some(Pending {
                timeout_ns: None,
                resolution_of: Some(target),
                disposition: Some(Disposition::Posts {
                    source_ordinals: vec![0, 1],
                }),
            });
            let req = two_leg_request(
                book,
                cx,
                cfg,
                p,
                EntryClass::RESOLUTION,
                b"lc-settle",
                "lc settle",
                50,
                false,
                Vec::new(),
                pending.clone(),
            );
            match book.post(cx, req).await.expect("kernel settle") {
                Ok(Posted::Committed { entry_ref, .. }) => {
                    let head_after = book.head(cx).expect("head");
                    let retry_req = two_leg_request(
                        book,
                        cx,
                        cfg,
                        p,
                        EntryClass::RESOLUTION,
                        b"lc-settle",
                        "lc settle",
                        50,
                        false,
                        Vec::new(),
                        pending,
                    );
                    let retry = book
                        .post(cx, retry_req)
                        .await
                        .expect("retry settle")
                        .expect("immediate retry must succeed");
                    assert!(
                        matches!(retry, Posted::AlreadyRecorded { entry_ref: r, .. } if r == entry_ref),
                        "immediate retry of Settle({p:?}) must return AlreadyRecorded: {retry:?}"
                    );
                    assert_eq!(book.head(cx).expect("head"), head_after, "retry moved head");
                    StepExecution {
                        outcome: StepOutcome::Recorded,
                        refusal_exit: None,
                        recorded_vid: Some(entry_ref.vid),
                        new_primary_entry: None,
                        new_primary_reversal: None,
                        new_primary_hold: None,
                        new_reopen_plan: None,
                        new_reopen_approval: None,
                        clear_reopen_approvals: false,
                    }
                }
                Ok(Posted::AlreadyRecorded { entry_ref, .. }) => StepExecution {
                    outcome: StepOutcome::AlreadyRecorded,
                    refusal_exit: None,
                    recorded_vid: Some(entry_ref.vid),
                    new_primary_entry: None,
                    new_primary_reversal: None,
                    new_primary_hold: None,
                    new_reopen_plan: None,
                    new_reopen_approval: None,
                    clear_reopen_approvals: false,
                },
                Err(refusal) => StepExecution::refused(refusal),
            }
        }
        CoreCommand::Void(p) => {
            let target = branch
                .primary_hold
                .unwrap_or_else(HarnessConfig::missing_hold_ref);
            let req = void_request(book, cx, cfg, p, target);
            match book.post(cx, req).await.expect("kernel void") {
                Ok(Posted::Committed { entry_ref, .. }) => {
                    let head_after = book.head(cx).expect("head");
                    let retry_req = void_request(book, cx, cfg, p, target);
                    let retry = book
                        .post(cx, retry_req)
                        .await
                        .expect("retry void")
                        .expect("immediate retry must succeed");
                    assert!(
                        matches!(retry, Posted::AlreadyRecorded { entry_ref: r, .. } if r == entry_ref),
                        "immediate retry of Void({p:?}) must return AlreadyRecorded: {retry:?}"
                    );
                    assert_eq!(book.head(cx).expect("head"), head_after, "retry moved head");
                    StepExecution {
                        outcome: StepOutcome::Recorded,
                        refusal_exit: None,
                        recorded_vid: Some(entry_ref.vid),
                        new_primary_entry: None,
                        new_primary_reversal: None,
                        new_primary_hold: None,
                        new_reopen_plan: None,
                        new_reopen_approval: None,
                        clear_reopen_approvals: false,
                    }
                }
                Ok(Posted::AlreadyRecorded { entry_ref, .. }) => StepExecution {
                    outcome: StepOutcome::AlreadyRecorded,
                    refusal_exit: None,
                    recorded_vid: Some(entry_ref.vid),
                    new_primary_entry: None,
                    new_primary_reversal: None,
                    new_primary_hold: None,
                    new_reopen_plan: None,
                    new_reopen_approval: None,
                    clear_reopen_approvals: false,
                },
                Err(refusal) => StepExecution::refused(refusal),
            }
        }
        CoreCommand::Reverse(p) => {
            let target = branch
                .primary_entry
                .unwrap_or_else(HarnessConfig::missing_entry_ref);
            let sup = vec![Supersession {
                target,
                kind: SupersessionKind::Reverses,
                reason_code: REASON_CODE,
            }];
            let req = two_leg_request(
                book,
                cx,
                cfg,
                p,
                EntryClass::REVERSAL,
                b"lc-reverse",
                "lc reverse",
                100,
                true,
                sup.clone(),
                None,
            );
            match book.post(cx, req).await.expect("kernel reverse") {
                Ok(Posted::Committed { entry_ref, .. }) => {
                    let head_after = book.head(cx).expect("head");
                    let retry_req = two_leg_request(
                        book,
                        cx,
                        cfg,
                        p,
                        EntryClass::REVERSAL,
                        b"lc-reverse",
                        "lc reverse",
                        100,
                        true,
                        sup,
                        None,
                    );
                    let retry = book
                        .post(cx, retry_req)
                        .await
                        .expect("retry reverse")
                        .expect("immediate retry must succeed");
                    assert!(
                        matches!(retry, Posted::AlreadyRecorded { entry_ref: r, .. } if r == entry_ref),
                        "immediate retry of Reverse({p:?}) must return AlreadyRecorded: {retry:?}"
                    );
                    assert_eq!(book.head(cx).expect("head"), head_after, "retry moved head");
                    StepExecution {
                        outcome: StepOutcome::Recorded,
                        refusal_exit: None,
                        recorded_vid: Some(entry_ref.vid),
                        new_primary_entry: None,
                        new_primary_reversal: Some(entry_ref),
                        new_primary_hold: None,
                        new_reopen_plan: None,
                        new_reopen_approval: None,
                        clear_reopen_approvals: false,
                    }
                }
                Ok(Posted::AlreadyRecorded { entry_ref, .. }) => StepExecution {
                    outcome: StepOutcome::AlreadyRecorded,
                    refusal_exit: None,
                    recorded_vid: Some(entry_ref.vid),
                    new_primary_entry: None,
                    new_primary_reversal: None,
                    new_primary_hold: None,
                    new_reopen_plan: None,
                    new_reopen_approval: None,
                    clear_reopen_approvals: false,
                },
                Err(refusal) => StepExecution::refused(refusal),
            }
        }
        CoreCommand::Replace(p) => {
            let target = branch
                .primary_entry
                .unwrap_or_else(HarnessConfig::missing_entry_ref);
            let rev_sup = vec![Supersession {
                target,
                kind: SupersessionKind::Reverses,
                reason_code: REASON_CODE,
            }];
            let rep_sup = vec![Supersession {
                target,
                kind: SupersessionKind::Replaces,
                reason_code: REASON_CODE,
            }];
            let rev_req = two_leg_request(
                book,
                cx,
                cfg,
                p,
                EntryClass::REVERSAL,
                b"lc-replace-rev",
                "lc replace rev",
                100,
                true,
                rev_sup.clone(),
                None,
            );
            let rep_req = two_leg_request(
                book,
                cx,
                cfg,
                p,
                EntryClass::REPLACEMENT,
                b"lc-replace-new",
                "lc replace new",
                120,
                false,
                rep_sup.clone(),
                None,
            );
            match book
                .post_replacement_pair(cx, rev_req, rep_req)
                .await
                .expect("kernel replace")
            {
                Ok((
                    Posted::Committed {
                        entry_ref: rev_ref, ..
                    },
                    Posted::Committed {
                        entry_ref: rep_ref, ..
                    },
                )) => {
                    let head_after = book.head(cx).expect("head");
                    let rev_retry = two_leg_request(
                        book,
                        cx,
                        cfg,
                        p,
                        EntryClass::REVERSAL,
                        b"lc-replace-rev",
                        "lc replace rev",
                        100,
                        true,
                        rev_sup,
                        None,
                    );
                    let rep_retry = two_leg_request(
                        book,
                        cx,
                        cfg,
                        p,
                        EntryClass::REPLACEMENT,
                        b"lc-replace-new",
                        "lc replace new",
                        120,
                        false,
                        rep_sup,
                        None,
                    );
                    let retry = book
                        .post_replacement_pair(cx, rev_retry, rep_retry)
                        .await
                        .expect("retry replace")
                        .expect("immediate retry must succeed");
                    assert!(
                        matches!(
                            retry,
                            (
                                Posted::AlreadyRecorded { entry_ref: r1, .. },
                                Posted::AlreadyRecorded { entry_ref: r2, .. }
                            ) if r1 == rev_ref && r2 == rep_ref
                        ),
                        "immediate retry of Replace({p:?}) must return AlreadyRecorded pair: {retry:?}"
                    );
                    assert_eq!(book.head(cx).expect("head"), head_after, "retry moved head");
                    StepExecution {
                        outcome: StepOutcome::Recorded,
                        refusal_exit: None,
                        recorded_vid: Some(rep_ref.vid),
                        new_primary_entry: None,
                        new_primary_reversal: None,
                        new_primary_hold: None,
                        new_reopen_plan: None,
                        new_reopen_approval: None,
                        clear_reopen_approvals: false,
                    }
                }
                Ok((
                    Posted::AlreadyRecorded { .. },
                    Posted::AlreadyRecorded {
                        entry_ref: rep_ref, ..
                    },
                )) => StepExecution {
                    outcome: StepOutcome::AlreadyRecorded,
                    refusal_exit: None,
                    recorded_vid: Some(rep_ref.vid),
                    new_primary_entry: None,
                    new_primary_reversal: None,
                    new_primary_hold: None,
                    new_reopen_plan: None,
                    new_reopen_approval: None,
                    clear_reopen_approvals: false,
                },
                Ok(other) => panic!("unexpected mixed replacement pair outcome: {other:?}"),
                Err(refusal) => StepExecution::refused(refusal),
            }
        }
        CoreCommand::Undo(p) => {
            let target = branch
                .primary_reversal
                .unwrap_or_else(HarnessConfig::missing_reversal_ref);
            let sup = vec![Supersession {
                target,
                kind: SupersessionKind::Reverses,
                reason_code: REASON_CODE,
            }];
            let req = two_leg_request(
                book,
                cx,
                cfg,
                p,
                EntryClass::REVERSAL,
                b"lc-undo",
                "lc undo",
                100,
                false,
                sup.clone(),
                None,
            );
            match book.post(cx, req).await.expect("kernel undo") {
                Ok(Posted::Committed { entry_ref, .. }) => {
                    let head_after = book.head(cx).expect("head");
                    let retry_req = two_leg_request(
                        book,
                        cx,
                        cfg,
                        p,
                        EntryClass::REVERSAL,
                        b"lc-undo",
                        "lc undo",
                        100,
                        false,
                        sup,
                        None,
                    );
                    let retry = book
                        .post(cx, retry_req)
                        .await
                        .expect("retry undo")
                        .expect("immediate retry must succeed");
                    assert!(
                        matches!(retry, Posted::AlreadyRecorded { entry_ref: r, .. } if r == entry_ref),
                        "immediate retry of Undo({p:?}) must return AlreadyRecorded: {retry:?}"
                    );
                    assert_eq!(book.head(cx).expect("head"), head_after, "retry moved head");
                    StepExecution {
                        outcome: StepOutcome::Recorded,
                        refusal_exit: None,
                        recorded_vid: Some(entry_ref.vid),
                        new_primary_entry: None,
                        new_primary_reversal: None,
                        new_primary_hold: None,
                        new_reopen_plan: None,
                        new_reopen_approval: None,
                        clear_reopen_approvals: false,
                    }
                }
                Ok(Posted::AlreadyRecorded { entry_ref, .. }) => StepExecution {
                    outcome: StepOutcome::AlreadyRecorded,
                    refusal_exit: None,
                    recorded_vid: Some(entry_ref.vid),
                    new_primary_entry: None,
                    new_primary_reversal: None,
                    new_primary_hold: None,
                    new_reopen_plan: None,
                    new_reopen_approval: None,
                    clear_reopen_approvals: false,
                },
                Err(refusal) => StepExecution::refused(refusal),
            }
        }
        CoreCommand::SoftClose(p) | CoreCommand::Close(p) => {
            let (transition, prefix) = match cmd {
                CoreCommand::SoftClose(_) => (PeriodTransition::SoftClose, "lc-softclose"),
                CoreCommand::Close(_) => (PeriodTransition::Close, "lc-close"),
                _ => unreachable!(),
            };
            let (_, version_before) = observe_period(book);
            let key = format!("{prefix}-v{version_before}");
            let cap = HarnessConfig::capability(p);
            match book
                .transition_period(
                    cx,
                    PERIOD_CODE,
                    transition,
                    HarnessConfig::principal_vid(p),
                    REASON_CODE,
                    key.as_bytes(),
                    &cap,
                )
                .await
                .expect("kernel period transition")
            {
                Ok(Transitioned {
                    control_entry,
                    already_recorded: false,
                    ..
                }) => {
                    let head_after = book.head(cx).expect("head");
                    // Law 3a: repeating immediately with the same explicit key returns
                    // `AlreadyRecorded` with the exact same control entry and leaves head unchanged.
                    let explicit_retry = book
                        .transition_period(
                            cx,
                            PERIOD_CODE,
                            transition,
                            HarnessConfig::principal_vid(p),
                            REASON_CODE,
                            key.as_bytes(),
                            &cap,
                        )
                        .await
                        .expect("explicit retry")
                        .expect("explicit-key transition retry must succeed");
                    assert!(
                        explicit_retry.already_recorded
                            && explicit_retry.control_entry == control_entry,
                        "explicit-key retry of {cmd:?} must return AlreadyRecorded with same control_entry: {explicit_retry:?}"
                    );
                    assert_eq!(book.head(cx).expect("head"), head_after, "retry moved head");

                    // Law 3b (`fa-r8zg.53` item 5): repeating with a new default key derived from
                    // the period's new version refuses with `FA-REF-040` and changes nothing.
                    let (_, version_after) = observe_period(book);
                    let next_key = format!("{prefix}-v{version_after}");
                    let versioned_retry = book
                        .transition_period(
                            cx,
                            PERIOD_CODE,
                            transition,
                            HarnessConfig::principal_vid(p),
                            REASON_CODE,
                            next_key.as_bytes(),
                            &cap,
                        )
                        .await
                        .expect("versioned retry")
                        .expect_err("version-keyed repeat of period transition must refuse");
                    assert_eq!(versioned_retry.code, fa_journal::refusal::code::TRANSITION);
                    assert_eq!(
                        book.head(cx).expect("head"),
                        head_after,
                        "refusal moved head"
                    );

                    StepExecution {
                        outcome: StepOutcome::Recorded,
                        refusal_exit: None,
                        recorded_vid: Some(control_entry),
                        new_primary_entry: None,
                        new_primary_reversal: None,
                        new_primary_hold: None,
                        new_reopen_plan: Some(None),
                        new_reopen_approval: None,
                        clear_reopen_approvals: true,
                    }
                }
                Ok(Transitioned {
                    control_entry,
                    already_recorded: true,
                    ..
                }) => StepExecution {
                    outcome: StepOutcome::AlreadyRecorded,
                    refusal_exit: None,
                    recorded_vid: Some(control_entry),
                    new_primary_entry: None,
                    new_primary_reversal: None,
                    new_primary_hold: None,
                    new_reopen_plan: None,
                    new_reopen_approval: None,
                    clear_reopen_approvals: false,
                },
                Err(refusal) => StepExecution::refused(refusal),
            }
        }
        CoreCommand::ApproveReopen(p) => {
            let (period_state, version) = observe_period(book);
            let reopen_t = PeriodTransition::Reopen {
                to: PeriodState::Open,
            };
            let (plan, created_new_plan) = if let Some(existing) = &branch.reopen_plan {
                (existing.clone(), false)
            } else {
                let target_principal = branch.model.period_closer.unwrap_or(p);
                let plan_key = format!("lc-reopen-v{version}");
                match book
                    .plan_transition(
                        cx,
                        PERIOD_CODE,
                        reopen_t,
                        HarnessConfig::principal_vid(target_principal),
                        REASON_CODE,
                        plan_key.as_bytes(),
                    )
                    .expect("kernel plan_transition")
                {
                    Ok(plan) => (plan, true),
                    Err(refusal) => {
                        assert_ne!(
                            period_state,
                            CorePeriod::SoftClosed,
                            "a SoftClosed period's reopen can be planned: {refusal:?}"
                        );
                        return StepExecution::refused(refusal);
                    }
                }
            };
            let digest = book
                .plan_digest(&plan)
                .expect("plan_digest")
                .expect("valid plan digest");
            let cap = HarnessConfig::capability(p);
            let key = cfg.signing_key(p);
            match book
                .approve_signed(cx, cap.clone(), digest, key)
                .await
                .expect("kernel approve_signed")
            {
                Ok(Approved::Recorded { approval, .. }) => {
                    let head_after = book.head(cx).expect("head");
                    let retry = book
                        .approve_signed(cx, cap, digest, key)
                        .await
                        .expect("retry approve")
                        .expect("immediate retry must succeed");
                    assert!(
                        matches!(retry, Approved::AlreadyRecorded { approval: a, .. } if a == approval),
                        "immediate retry of ApproveReopen({p:?}) must return AlreadyRecorded: {retry:?}"
                    );
                    assert_eq!(book.head(cx).expect("head"), head_after, "retry moved head");
                    StepExecution {
                        outcome: StepOutcome::Recorded,
                        refusal_exit: None,
                        recorded_vid: Some(approval.approval_vid),
                        new_primary_entry: None,
                        new_primary_reversal: None,
                        new_primary_hold: None,
                        new_reopen_plan: created_new_plan.then_some(Some(plan)),
                        new_reopen_approval: Some((p, approval)),
                        clear_reopen_approvals: false,
                    }
                }
                Ok(Approved::AlreadyRecorded { approval, .. }) => StepExecution {
                    outcome: StepOutcome::AlreadyRecorded,
                    refusal_exit: None,
                    recorded_vid: Some(approval.approval_vid),
                    new_primary_entry: None,
                    new_primary_reversal: None,
                    new_primary_hold: None,
                    new_reopen_plan: None,
                    new_reopen_approval: None,
                    clear_reopen_approvals: false,
                },
                Err(refusal) => StepExecution::refused(refusal),
            }
        }
        CoreCommand::Reopen(p) => {
            let (_, version) = observe_period(book);
            let reopen_t = PeriodTransition::Reopen {
                to: PeriodState::Open,
            };
            let (plan, approvals): (TransitionPlan, Vec<ApprovalRef>) =
                if branch.model.period_closer == Some(p)
                    && let Some(existing) = &branch.reopen_plan
                {
                    let other_approval = match p.swap() {
                        Person::A => branch.reopen_approval_a,
                        Person::B => branch.reopen_approval_b,
                    };
                    let self_approval = match p {
                        Person::A => branch.reopen_approval_a,
                        Person::B => branch.reopen_approval_b,
                    };
                    let chosen = other_approval
                        .or(self_approval)
                        .into_iter()
                        .collect::<Vec<_>>();
                    (existing.clone(), chosen)
                } else {
                    let plan_key =
                        format!("lc-reopen-v{version}-{}", HarnessConfig::person_label(p));
                    match book
                        .plan_transition(
                            cx,
                            PERIOD_CODE,
                            reopen_t,
                            HarnessConfig::principal_vid(p),
                            REASON_CODE,
                            plan_key.as_bytes(),
                        )
                        .expect("kernel plan_transition")
                    {
                        Ok(plan) => (plan, Vec::new()),
                        Err(refusal) => return StepExecution::refused(refusal),
                    }
                };
            let cap = HarnessConfig::capability(p);
            match book
                .transition_planned(cx, &plan, reopen_t, &cap, &approvals)
                .await
                .expect("kernel transition_planned")
            {
                Ok(Transitioned {
                    control_entry,
                    already_recorded: false,
                    ..
                }) => {
                    let head_after = book.head(cx).expect("head");
                    let retry = book
                        .transition_planned(cx, &plan, reopen_t, &cap, &approvals)
                        .await
                        .expect("retry reopen")
                        .expect("immediate retry of planned reopen must succeed");
                    assert!(
                        retry.already_recorded && retry.control_entry == control_entry,
                        "immediate retry of Reopen({p:?}) must return AlreadyRecorded: {retry:?}"
                    );
                    assert_eq!(book.head(cx).expect("head"), head_after, "retry moved head");
                    StepExecution {
                        outcome: StepOutcome::Recorded,
                        refusal_exit: None,
                        recorded_vid: Some(control_entry),
                        new_primary_entry: None,
                        new_primary_reversal: None,
                        new_primary_hold: None,
                        new_reopen_plan: Some(None),
                        new_reopen_approval: None,
                        clear_reopen_approvals: true,
                    }
                }
                Ok(Transitioned {
                    control_entry,
                    already_recorded: true,
                    ..
                }) => StepExecution {
                    outcome: StepOutcome::AlreadyRecorded,
                    refusal_exit: None,
                    recorded_vid: Some(control_entry),
                    new_primary_entry: None,
                    new_primary_reversal: None,
                    new_primary_hold: None,
                    new_reopen_plan: None,
                    new_reopen_approval: None,
                    clear_reopen_approvals: false,
                },
                Err(refusal) => StepExecution::refused(refusal),
            }
        }
    };

    if mode == DriverMode::PlantedRefusedReopenAsRecorded
        && matches!(cmd, CoreCommand::Reopen(_))
        && exec.outcome == StepOutcome::Refused(fa_journal::refusal::code::APPROVALS)
    {
        exec.outcome = StepOutcome::Recorded;
    }

    exec
}

async fn seed_initial_branch(cx: &PurposeContexts) -> (HarnessConfig, KernelBranch) {
    let book_id = Id128([0x53; 16]);
    let (mut book_spec, usd) = spec(book_id);
    book_spec.time_zone_policy = Some(fa_journal::TimeZonePolicy::Utc);
    let keys = BookKeys::for_development(0x53);
    let day = DateDay::from_ymd(2026, 3, 15).expect("valid day");
    let vfs = MemVfs::new().expect("seed MemVfs");
    let mut book = AsyncBook::create_with_vfs(
        cx,
        vfs.clone(),
        Path::new(BOOK_DIR),
        keys.clone(),
        book_spec,
        Entropy::deterministic(0x5300),
    )
    .await
    .expect("create book");

    let admin_a = HarnessConfig::principal_vid(Person::A);
    let admin_b = HarnessConfig::principal_vid(Person::B);
    book.install_chart(
        cx,
        &chart(usd),
        admin_a,
        day,
        b"lc-chart",
        &Capability::embedded(admin_a, &["schema_change"]).expect("cap"),
    )
    .await
    .expect("install chart")
    .expect("admitted");
    book.create_periods(
        cx,
        2026,
        admin_a,
        &Capability::embedded(admin_a, &["schema_change"]).expect("cap"),
    )
    .await
    .expect("create periods")
    .expect("admitted");
    book.transition_period(
        cx,
        PERIOD_CODE,
        PeriodTransition::Open,
        admin_a,
        REASON_CODE,
        b"lc-open-march",
        &Capability::embedded(admin_a, &["close"]).expect("cap"),
    )
    .await
    .expect("open period")
    .expect("admitted");

    let key_a = SigningKey::from_seed(&[0xA1; 32]);
    let key_b = SigningKey::from_seed(&[0xB2; 32]);
    book.register_principal_key(
        cx,
        Capability::embedded(admin_a, &["approve"]).expect("cap"),
        &key_a,
        None,
        day,
        b"lc-key-a",
        "Register principal A signing key",
    )
    .await
    .expect("register key A")
    .expect("admitted");
    book.register_principal_key(
        cx,
        Capability::embedded(admin_b, &["approve"]).expect("cap"),
        &key_b,
        None,
        day,
        b"lc-key-b",
        "Register principal B signing key",
    )
    .await
    .expect("register key B")
    .expect("admitted");

    let doc = Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: admin_a,
        bytes: b"Invoice: lifecycle conformance source document".to_vec(),
    };
    book.add_document(cx, &doc)
        .await
        .expect("add doc")
        .expect("admitted");

    let head = book.head(cx).expect("initial head");
    assert_verify_book_green(&book, cx, &[]);
    drop(book);

    let reg = fa_registry::ExitCodes::embedded().expect("exit_codes.toml");
    let listed_exits: BTreeSet<u8> = [
        "usage",
        "refusal",
        "environment",
        "foundation",
        "conflict",
        "safety",
        "verification",
    ]
    .into_iter()
    .map(|name| reg.code(name).expect("registered exit code"))
    .collect();

    let cfg = HarnessConfig {
        book_id,
        keys,
        usd,
        day,
        doc,
        key_a,
        key_b,
        listed_exits,
    };
    let root = KernelBranch {
        vfs,
        model: CoreState::initial(),
        path: Vec::new(),
        head,
        primary_entry: None,
        primary_reversal: None,
        primary_hold: None,
        reopen_plan: None,
        reopen_approval_a: None,
        reopen_approval_b: None,
        recorded_ids: BTreeMap::new(),
    };
    (cfg, root)
}

/// An open book on the heap: the walk keeps one across steps that are deep
/// themselves, and held inline it would make the walk's own future larger.
type OpenBook = Box<AsyncBook<MemVfs>>;

fn open_book<'a>(
    cx: &'a PurposeContexts,
    cfg: &'a HarnessConfig,
    vfs: MemVfs,
    entropy: u64,
) -> Pin<Box<dyn Future<Output = OpenBook> + 'a>> {
    Box::pin(async move {
        let book = AsyncBook::open_with_vfs(
            cx,
            vfs,
            Path::new(BOOK_DIR),
            cfg.keys.clone(),
            Entropy::deterministic(0x5300 + entropy),
        )
        .await
        .expect("open the book of a branch");
        Box::new(book)
    })
}

async fn run_conformance_bfs(
    cx: &PurposeContexts,
    max_depth: usize,
    time_budget: Duration,
    mode: DriverMode,
) -> ConformanceSummary {
    let t0 = Instant::now();
    let model = KernelCoreModel::clean();
    let (cfg, initial) = seed_initial_branch(cx).await;

    let mut queue: VecDeque<KernelBranch> = VecDeque::new();
    queue.push_back(initial);

    let mut states_visited = 1usize;
    let mut steps_executed = 0usize;
    let mut verify_book_runs = 0usize;
    let mut completed_depth = 0usize;
    let mut timed_out = false;
    let mut commands_recorded: BTreeSet<&'static str> = BTreeSet::new();
    let mut refusal_ids_reached: BTreeSet<&'static str> = BTreeSet::new();
    let mut mismatch: Option<ConformanceMismatch> = None;
    let mut entropy_counter: u64 = 1;

    while let Some(branch) = queue.pop_front() {
        let depth = branch.path.len();
        if depth > completed_depth {
            completed_depth = depth;
        }
        if depth >= max_depth {
            // Law 5: `verify book` passes at the end of every leaf path.
            let leaf_book = open_book(cx, &cfg, branch.vfs.clone(), entropy_counter).await;
            assert_verify_book_green(&leaf_book, cx, &branch.path);
            verify_book_runs += 1;
            continue;
        }

        if t0.elapsed() >= time_budget {
            timed_out = true;
            break;
        }

        let cmds = model.commands(&branch.model, depth);
        // Copying and opening the book is most of a step. A command that
        // records nothing leaves the book as it was (laws 2 and 4 below), so
        // these commands of one state share an open book; a command that
        // records gets its own copy.
        let mut unchanged: Option<(MemVfs, OpenBook)> = None;
        for cmd in cmds {
            if t0.elapsed() >= time_budget {
                timed_out = true;
                break;
            }
            steps_executed += 1;
            entropy_counter = entropy_counter.wrapping_add(1);

            let (expected_next, expected_outcome) = model.step(&branch.model, &cmd);
            let records = expected_outcome == StepOutcome::Recorded;
            let (child_vfs, mut book) = match unchanged.take_if(|_| !records) {
                Some(opened) => opened,
                None => {
                    let vfs = clone_mem_vfs(&branch.vfs, Path::new(BOOK_DIR)).await;
                    let book = open_book(cx, &cfg, vfs.clone(), entropy_counter).await;
                    (vfs, book)
                }
            };

            let exec = execute_step(&mut book, cx, &cfg, &branch, cmd, mode).await;
            let mut step_path = branch.path.clone();
            step_path.push(cmd);

            if exec.outcome != expected_outcome {
                let fa_commands: Vec<String> =
                    step_path.iter().copied().map(render_fa_command).collect();
                mismatch = Some(ConformanceMismatch {
                    path: step_path,
                    fa_commands,
                    model_outcome: expected_outcome,
                    kernel_outcome: exec.outcome,
                    detail: format!(
                        "outcome diverged at depth {}: model={expected_outcome:?} kernel={:?}",
                        depth + 1,
                        exec.outcome
                    ),
                });
                break;
            }

            let head_after = book.head(cx).expect("head after step");
            let (period_after, _) = observe_period(&book);
            let (posted_bal, pending_bal) = observe_balances(&book, cx, &cfg);

            match exec.outcome {
                StepOutcome::Refused(code) => {
                    refusal_ids_reached.insert(code);
                    // Law 1: refusal exit class is listed in `exit_codes.toml`.
                    let exit = exec.refusal_exit.expect("refusal carries exit class");
                    assert!(
                        cfg.listed_exits.contains(&exit),
                        "unlisted refusal exit class {exit} on {step_path:?} ({code})"
                    );
                    // Law 2: refusal changes nothing.
                    assert_eq!(
                        head_after, branch.head,
                        "refusal moved head on {step_path:?}"
                    );
                    assert_eq!(
                        period_after, branch.model.period,
                        "refusal moved period on {step_path:?}"
                    );
                    assert_eq!(
                        posted_bal, branch.model.balance,
                        "refusal moved posted balance on {step_path:?}"
                    );
                    assert_eq!(
                        pending_bal,
                        branch.model.pending_balance(),
                        "refusal moved pending balance on {step_path:?}"
                    );
                    unchanged = Some((child_vfs, book));
                }
                StepOutcome::AlreadyRecorded => {
                    // Law 4: late retry changes nothing and names the same record.
                    assert_eq!(
                        head_after, branch.head,
                        "AlreadyRecorded moved head on {step_path:?}"
                    );
                    assert_eq!(
                        period_after, branch.model.period,
                        "AlreadyRecorded moved period on {step_path:?}"
                    );
                    assert_eq!(
                        posted_bal, branch.model.balance,
                        "AlreadyRecorded moved posted balance on {step_path:?}"
                    );
                    assert_eq!(
                        pending_bal,
                        branch.model.pending_balance(),
                        "AlreadyRecorded moved pending balance on {step_path:?}"
                    );
                    if let Some(&prior_vid) = branch.recorded_ids.get(&cmd) {
                        assert_eq!(
                            exec.recorded_vid,
                            Some(prior_vid),
                            "late retry of {cmd:?} returned a different record id on {step_path:?}"
                        );
                    }
                    // When retrying the primary `Post` after it was reversed or replaced,
                    // confirm lineage reports that reversal/replacement honestly.
                    if let CoreCommand::Post(p) = cmd
                        && branch.model.primary_entry_author == Some(p)
                        && let Some(orig) = branch.primary_entry
                    {
                        let lineage = book
                            .explain_entry_lineage(cx, orig.vid, None)
                            .expect("explain_entry_lineage")
                            .expect("primary entry has lineage");
                        match branch.model.entry {
                            fa_reference::lifecycle::EntryLifecycle::Reversed { .. } => {
                                assert!(
                                    lineage.fully_reversed,
                                    "late retry of reversed primary entry must show fully_reversed on {step_path:?}"
                                );
                            }
                            fa_reference::lifecycle::EntryLifecycle::Replaced { .. } => {
                                assert!(
                                    lineage.replaced_by.is_some(),
                                    "late retry of replaced primary entry must show replaced_by on {step_path:?}"
                                );
                            }
                            _ => {}
                        }
                    }
                    unchanged = Some((child_vfs, book));
                }
                StepOutcome::Recorded => {
                    commands_recorded.insert(CoreCommand::name(cmd));
                    if head_after != CommitSeq(branch.head.0 + 1)
                        || period_after != expected_next.period
                        || posted_bal != expected_next.balance
                        || pending_bal != expected_next.pending_balance()
                    {
                        let fa_commands: Vec<String> =
                            step_path.iter().copied().map(render_fa_command).collect();
                        mismatch = Some(ConformanceMismatch {
                            path: step_path,
                            fa_commands,
                            model_outcome: expected_outcome,
                            kernel_outcome: exec.outcome,
                            detail: format!(
                                "state diverged after Recorded: head {} vs {}, period {:?} vs {:?}, posted_bal {} vs {}, pending_bal {} vs {}",
                                head_after.0,
                                branch.head.0 + 1,
                                period_after,
                                expected_next.period,
                                posted_bal,
                                expected_next.balance,
                                pending_bal,
                                expected_next.pending_balance(),
                            ),
                        });
                        break;
                    }
                    model
                        .check(&expected_next, &step_path)
                        .expect("clean model invariant must hold on every recorded state");

                    drop(book);
                    let mut next_recorded_ids = branch.recorded_ids.clone();
                    if let Some(vid) = exec.recorded_vid {
                        next_recorded_ids.insert(cmd, vid);
                    }
                    let mut next_branch = KernelBranch {
                        vfs: child_vfs,
                        model: expected_next,
                        path: step_path,
                        head: head_after,
                        primary_entry: exec.new_primary_entry.or(branch.primary_entry),
                        primary_reversal: exec.new_primary_reversal.or(branch.primary_reversal),
                        primary_hold: exec.new_primary_hold.or(branch.primary_hold),
                        reopen_plan: match exec.new_reopen_plan {
                            Some(updated) => updated,
                            None => branch.reopen_plan.clone(),
                        },
                        reopen_approval_a: if exec.clear_reopen_approvals {
                            None
                        } else {
                            branch.reopen_approval_a
                        },
                        reopen_approval_b: if exec.clear_reopen_approvals {
                            None
                        } else {
                            branch.reopen_approval_b
                        },
                        recorded_ids: next_recorded_ids,
                    };
                    if let Some((who, approval)) = exec.new_reopen_approval {
                        match who {
                            Person::A => next_branch.reopen_approval_a = Some(approval),
                            Person::B => next_branch.reopen_approval_b = Some(approval),
                        }
                    }
                    states_visited += 1;
                    queue.push_back(next_branch);
                }
            }
        }

        if mismatch.is_some() || timed_out {
            break;
        }
    }

    let commands_never_recorded: Vec<&'static str> = CoreCommand::ALL_NAMES
        .iter()
        .copied()
        .filter(|name| !commands_recorded.contains(name))
        .collect();

    ConformanceSummary {
        max_depth,
        completed_depth,
        timed_out,
        states_visited,
        steps_executed,
        verify_book_runs,
        commands_never_recorded,
        refusal_ids_reached,
        elapsed: t0.elapsed(),
        mismatch,
    }
}

#[test]
fn every_short_sequence_gives_the_models_answer() {
    let max_depth = std::env::var("FA_LIFECYCLE_DEPTH")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(DEFAULT_CONFORMANCE_DEPTH);
    let budget_secs = std::env::var("FA_LIFECYCLE_BUDGET_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_TIME_BUDGET_SECS);
    let (runtime, root) = Book::runtime_and_root().expect("runtime");
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let summary = runtime.block_on(run_conformance_bfs(
        &cx,
        max_depth,
        Duration::from_secs(budget_secs),
        DriverMode::Honest,
    ));
    eprintln!("{}", summary.log_line("kernel_core", 0));

    assert!(
        !summary.timed_out,
        "not complete: lifecycle conformance timed out at depth {}/{} ({})",
        summary.completed_depth,
        summary.max_depth,
        summary.log_line("kernel_core", 0)
    );
    if let Some(ref diff) = summary.mismatch {
        panic!(
            "kernel diverged from KernelCoreModel:\n{}\nmodel={:?} kernel={:?}\nfa commands:\n  {}",
            diff.detail,
            diff.model_outcome,
            diff.kernel_outcome,
            diff.fa_commands.join("\n  ")
        );
    }
    assert!(
        summary.commands_never_recorded.is_empty(),
        "dead command(s) never succeeded on real kernel: {:?}\n{}",
        summary.commands_never_recorded,
        summary.log_line("kernel_core", 0)
    );
    let unreached_refusals: Vec<&'static str> = CORE_REFUSAL_IDS
        .iter()
        .copied()
        .filter(|id| !summary.refusal_ids_reached.contains(id))
        .collect();
    assert!(
        unreached_refusals.is_empty(),
        "declared refusal id(s) never reached on real kernel: {:?}\n{}",
        unreached_refusals,
        summary.log_line("kernel_core", 0)
    );
    assert!(
        summary.verify_book_runs > 0,
        "verify book must run on every terminal path"
    );
}

#[test]
fn a_planted_kernel_difference_is_found_with_its_shortest_path() {
    let (runtime, root) = Book::runtime_and_root().expect("runtime");
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let summary = runtime.block_on(run_conformance_bfs(
        &cx,
        3,
        Duration::from_secs(30),
        DriverMode::PlantedRefusedReopenAsRecorded,
    ));
    let diff = summary
        .mismatch
        .as_ref()
        .expect("planted driver difference MUST be caught");
    eprintln!(
        "{}\ndifference path={:?} model={:?} kernel={:?}\nfa commands:\n  {}",
        summary.log_line("kernel_core_planted", 1),
        diff.path,
        diff.model_outcome,
        diff.kernel_outcome,
        diff.fa_commands.join("\n  "),
    );

    assert_eq!(
        diff.path,
        vec![
            CoreCommand::SoftClose(Person::A),
            CoreCommand::Reopen(Person::A),
        ],
        "BFS must find the shortest counterexample path (depth 2: SoftClose(A) -> Reopen(A))"
    );
    assert_eq!(
        diff.model_outcome,
        StepOutcome::Refused(fa_journal::refusal::code::APPROVALS)
    );
    assert_eq!(diff.kernel_outcome, StepOutcome::Recorded);
    assert_eq!(diff.fa_commands.len(), 2);
    assert!(
        diff.fa_commands[0].starts_with("fa period soft-close FY2026-P03"),
        "{:?}",
        diff.fa_commands
    );
    assert!(
        diff.fa_commands[1].starts_with("fa period reopen FY2026-P03"),
        "{:?}",
        diff.fa_commands
    );
}
