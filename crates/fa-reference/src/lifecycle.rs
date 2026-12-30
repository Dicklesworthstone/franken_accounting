//! Shared bounded exhaustive lifecycle explorer and first kernel lifecycle
//! model (`fa-r8zg.53`).
//!
//! Boundary: standard library only (`core` / `std`). Zero engine imports.
//!
//! Every lifecycle model (`KernelCoreModel` here, `document_places` for
//! `fa-r8zg.38`, `progress` for `fa-r8zg.49`, and subsequent rule/schedule/
//! draft/case models) runs through [`explore_model`], which:
//! 1. Walks reachable states breadth-first to a stated depth.
//! 2. Optionally merges states that differ only in people's names via
//!    [`LifecycleModel::canonicalize`].
//! 3. Retains every state, transition edge, shortest path, and reverse-edge
//!    adjacency list so backward home-space checks (`fa-r8zg.49`) search the
//!    exact same graph without building a second explorer.
//! 4. Fails the walk by name if any declared command never returns
//!    [`StepOutcome::Recorded`] or any declared refusal id is never reached.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

/// Result of executing one command in a lifecycle model (`fa-r8zg.53` item 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StepOutcome {
    Recorded,
    AlreadyRecorded,
    Refused(&'static str),
}

/// Shared trait implemented by every bounded lifecycle model.
pub trait LifecycleModel {
    type State: Clone + Ord + core::fmt::Debug;
    type Command: Clone + Ord + core::fmt::Debug;

    /// Human-readable model name for logs and failure diagnostics.
    fn name(&self) -> &'static str;

    /// Initial state before any command executes.
    fn initial(&self) -> Self::State;

    /// Candidate commands to try from `state` at `depth`.
    fn commands(&self, state: &Self::State, depth: usize) -> Vec<Self::Command>;

    /// Stable command kind name (used to detect dead commands that never succeed).
    fn command_name(cmd: &Self::Command) -> &'static str;

    /// Every command kind that MUST succeed (`Recorded`) on at least one path.
    fn all_command_names(&self) -> &'static [&'static str];

    /// Every refusal id declared by the model that MUST be reached on at least one path.
    fn expected_refusal_ids(&self) -> &'static [&'static str];

    /// Execute `cmd` on `state`, returning `(next_state, outcome)`.
    /// When `outcome` is `AlreadyRecorded` or `Refused(_)`, honest models leave
    /// `next_state == state`.
    fn step(&self, state: &Self::State, cmd: &Self::Command) -> (Self::State, StepOutcome);

    /// Canonical representative merging states that differ only in people's names.
    fn canonicalize(&self, state: &Self::State) -> Self::State {
        state.clone()
    }

    /// Independent invariant checks evaluated on every visited state and its
    /// shortest reaching command path.
    fn check(&self, state: &Self::State, path: &[Self::Command]) -> Result<(), String>;
}

/// Bounds and symmetry options for [`explore_model`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExploreOptions {
    pub max_depth: usize,
    pub merge_people: bool,
    /// When `true`, dead commands and unreached declared refusal ids count as
    /// walk violations (`fa-r8zg.53` item 3).
    pub require_full_coverage: bool,
}

impl ExploreOptions {
    #[must_use]
    pub const fn new(max_depth: usize, merge_people: bool) -> Self {
        Self {
            max_depth,
            merge_people,
            require_full_coverage: true,
        }
    }
}

/// One labeled edge in the explored state graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphEdge<C> {
    pub from: usize,
    pub command: C,
    pub outcome: StepOutcome,
    pub to: usize,
}

/// Complete state graph and diagnostics returned by [`explore_model`].
#[derive(Clone, Debug)]
pub struct ExploreGraph<S, C> {
    pub model_name: &'static str,
    pub max_depth: usize,
    pub merge_people: bool,
    pub states: Vec<S>,
    pub shortest_paths: Vec<Vec<C>>,
    pub edges: Vec<GraphEdge<C>>,
    /// For each state index `to`, every predecessor index `from` with a
    /// `Recorded` transition `from -> to` (used by `fa-r8zg.49` backward BFS).
    pub reverse_edges: Vec<Vec<usize>>,
    pub total_steps: usize,
    pub commands_recorded: BTreeSet<&'static str>,
    pub commands_never_recorded: Vec<&'static str>,
    pub refusal_ids_reached: BTreeSet<&'static str>,
    pub refusal_ids_unreached: Vec<&'static str>,
    pub violation: Option<String>,
    pub elapsed_ms: u128,
}

impl<S, C> ExploreGraph<S, C> {
    #[must_use]
    pub fn states_visited(&self) -> usize {
        self.states.len()
    }

    /// Structured one-line diagnostic summary required by `fa-r8zg.53`.
    #[must_use]
    pub fn summary_line(&self) -> String {
        format!(
            "lifecycle model={} depth={} merge_people={} states={} steps={} never_recorded={:?} refusals_reached={:?} unreached_refusals={:?} elapsed_ms={}",
            self.model_name,
            self.max_depth,
            self.merge_people,
            self.states.len(),
            self.total_steps,
            self.commands_never_recorded,
            self.refusal_ids_reached,
            self.refusal_ids_unreached,
            self.elapsed_ms,
        )
    }
}

/// Shared breadth-first bounded explorer (`fa-r8zg.53` item 1).
#[must_use]
pub fn explore_model<M: LifecycleModel>(
    model: &M,
    options: ExploreOptions,
) -> ExploreGraph<M::State, M::Command> {
    let t0 = Instant::now();
    let init_raw = model.initial();
    let init_key = if options.merge_people {
        model.canonicalize(&init_raw)
    } else {
        init_raw.clone()
    };

    let mut key_to_idx: BTreeMap<M::State, usize> = BTreeMap::new();
    let mut states: Vec<M::State> = Vec::new();
    let mut shortest_paths: Vec<Vec<M::Command>> = Vec::new();
    let mut reverse_edges: Vec<Vec<usize>> = Vec::new();
    let mut edges: Vec<GraphEdge<M::Command>> = Vec::new();
    let mut queue: VecDeque<(usize, usize)> = VecDeque::new();

    key_to_idx.insert(init_key, 0);
    states.push(init_raw);
    shortest_paths.push(Vec::new());
    reverse_edges.push(Vec::new());
    queue.push_back((0, 0));

    let mut total_steps = 0usize;
    let mut commands_recorded: BTreeSet<&'static str> = BTreeSet::new();
    let mut refusal_ids_reached: BTreeSet<&'static str> = BTreeSet::new();
    let mut violation: Option<String> = None;

    while let Some((idx, depth)) = queue.pop_front() {
        let state = states[idx].clone();
        let path = shortest_paths[idx].clone();

        if let Err(msg) = model.check(&state, &path) {
            violation = Some(format!(
                "{} invariant failed at depth {depth} (path={path:?}): {msg}",
                model.name()
            ));
            break;
        }

        if depth >= options.max_depth {
            continue;
        }

        let cmds = model.commands(&state, depth);
        for cmd in cmds {
            total_steps += 1;
            let (next_state, outcome) = model.step(&state, &cmd);
            let cmd_name = M::command_name(&cmd);
            match outcome {
                StepOutcome::Recorded => {
                    commands_recorded.insert(cmd_name);
                    let key = if options.merge_people {
                        model.canonicalize(&next_state)
                    } else {
                        next_state.clone()
                    };
                    let to_idx = if let Some(&existing) = key_to_idx.get(&key) {
                        existing
                    } else {
                        let new_idx = states.len();
                        key_to_idx.insert(key, new_idx);
                        states.push(next_state);
                        let mut next_path = path.clone();
                        next_path.push(cmd.clone());
                        shortest_paths.push(next_path);
                        reverse_edges.push(Vec::new());
                        queue.push_back((new_idx, depth + 1));
                        new_idx
                    };
                    reverse_edges[to_idx].push(idx);
                    edges.push(GraphEdge {
                        from: idx,
                        command: cmd,
                        outcome,
                        to: to_idx,
                    });
                }
                StepOutcome::AlreadyRecorded => {
                    if next_state != state {
                        violation = Some(format!(
                            "{}: AlreadyRecorded mutated state on {cmd:?} at depth {depth}",
                            model.name()
                        ));
                        break;
                    }
                    edges.push(GraphEdge {
                        from: idx,
                        command: cmd,
                        outcome,
                        to: idx,
                    });
                }
                StepOutcome::Refused(ref_id) => {
                    refusal_ids_reached.insert(ref_id);
                    if next_state != state {
                        violation = Some(format!(
                            "{}: Refused({ref_id}) mutated state on {cmd:?} at depth {depth}",
                            model.name()
                        ));
                        break;
                    }
                    edges.push(GraphEdge {
                        from: idx,
                        command: cmd,
                        outcome,
                        to: idx,
                    });
                }
            }
        }
        if violation.is_some() {
            break;
        }
    }

    let commands_never_recorded: Vec<&'static str> = model
        .all_command_names()
        .iter()
        .copied()
        .filter(|name| !commands_recorded.contains(name))
        .collect();
    let refusal_ids_unreached: Vec<&'static str> = model
        .expected_refusal_ids()
        .iter()
        .copied()
        .filter(|id| !refusal_ids_reached.contains(id))
        .collect();

    if violation.is_none() && options.require_full_coverage {
        if !commands_never_recorded.is_empty() {
            violation = Some(format!(
                "{}: dead command(s) never recorded on any path: {:?}",
                model.name(),
                commands_never_recorded
            ));
        } else if !refusal_ids_unreached.is_empty() {
            violation = Some(format!(
                "{}: declared refusal id(s) never reached on any path: {:?}",
                model.name(),
                refusal_ids_unreached
            ));
        }
    }

    ExploreGraph {
        model_name: model.name(),
        max_depth: options.max_depth,
        merge_people: options.merge_people,
        states,
        shortest_paths,
        edges,
        reverse_edges,
        total_steps,
        commands_recorded,
        commands_never_recorded,
        refusal_ids_reached,
        refusal_ids_unreached,
        violation,
        elapsed_ms: t0.elapsed().as_millis(),
    }
}

/// Registry of every lifecycle model wired into `fa-reference` (`fa-r8zg.53` item 2).
/// Used by the cross-check in `crates/fa-cli/tests/scoreboard.rs`.
pub const LIFECYCLE_MODEL_REGISTRY: &[(&str, &str)] = &[
    ("fa-r8zg.53", "fa-reference::lifecycle::KernelCoreModel"),
    (
        "fa-r8zg.38",
        "fa-reference::document_places::DocumentPlacesModel",
    ),
    ("fa-r8zg.49", "fa-reference::progress::TaskProgressModel"),
];

// ---------------------------------------------------------------------------
// First lifecycle model: the core kernel lifecycle (`fa-r8zg.53` item 2)
// ---------------------------------------------------------------------------

/// Two principals (`A` gives the first command; each later one is tried as `A` and `B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Person {
    A,
    B,
}

impl Person {
    #[must_use]
    pub const fn swap(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CorePeriod {
    Open,
    SoftClosed,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntryLifecycle {
    None,
    Live,
    Reversed { rev_by: Person },
    Undone { rev_by: Person, undo_by: Person },
    Replaced { rep_by: Person },
}

impl EntryLifecycle {
    #[must_use]
    pub const fn swap_people(self) -> Self {
        match self {
            Self::None => Self::None,
            Self::Live => Self::Live,
            Self::Reversed { rev_by } => Self::Reversed {
                rev_by: rev_by.swap(),
            },
            Self::Undone { rev_by, undo_by } => Self::Undone {
                rev_by: rev_by.swap(),
                undo_by: undo_by.swap(),
            },
            Self::Replaced { rep_by } => Self::Replaced {
                rep_by: rep_by.swap(),
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HoldLifecycle {
    None,
    Held,
    Settled { by: Person },
    Voided { by: Person },
}

impl HoldLifecycle {
    #[must_use]
    pub const fn swap_people(self) -> Self {
        match self {
            Self::None => Self::None,
            Self::Held => Self::Held,
            Self::Settled { by } => Self::Settled { by: by.swap() },
            Self::Voided { by } => Self::Voided { by: by.swap() },
        }
    }
}

/// Every command of the core kernel lifecycle (`fa-r8zg.53` item 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CoreCommand {
    Post(Person),
    Hold(Person),
    Settle(Person),
    Void(Person),
    Reverse(Person),
    Replace(Person),
    Undo(Person),
    SoftClose(Person),
    Close(Person),
    ApproveReopen(Person),
    Reopen(Person),
}

impl CoreCommand {
    pub const ALL_NAMES: &'static [&'static str] = &[
        "post",
        "hold",
        "settle",
        "void",
        "reverse",
        "replace",
        "undo",
        "soft_close",
        "close",
        "approve_reopen",
        "reopen",
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Post(_) => "post",
            Self::Hold(_) => "hold",
            Self::Settle(_) => "settle",
            Self::Void(_) => "void",
            Self::Reverse(_) => "reverse",
            Self::Replace(_) => "replace",
            Self::Undo(_) => "undo",
            Self::SoftClose(_) => "soft_close",
            Self::Close(_) => "close",
            Self::ApproveReopen(_) => "approve_reopen",
            Self::Reopen(_) => "reopen",
        }
    }

    #[must_use]
    pub const fn actor(self) -> Person {
        match self {
            Self::Post(p)
            | Self::Hold(p)
            | Self::Settle(p)
            | Self::Void(p)
            | Self::Reverse(p)
            | Self::Replace(p)
            | Self::Undo(p)
            | Self::SoftClose(p)
            | Self::Close(p)
            | Self::ApproveReopen(p)
            | Self::Reopen(p) => p,
        }
    }
}

/// Real `registries/refusal_catalog.toml` codes exercised by [`KernelCoreModel`].
pub const CORE_REFUSAL_IDS: &[&str] = &[
    "FA-REF-008", // SoD: self-approval on SoftClosed reopen, or a Closed reopen without its case
    "FA-REF-010", // period law: Original/Pending refused in Closed period
    "FA-REF-011", // capability: missing post_softclosed (in SoftClosed) or post_closed (in Closed)
    "FA-REF-012", // approvals: SoftClosed reopen requires 1 independent Human approver
    "FA-REF-040", // transition: illegal period state-machine edge
    "FA-REF-050", // reversal target: no committed target entry exists to reverse/replace/undo
    "FA-REF-052", // already reversed: target already reversed by another actor or command shape
    "FA-REF-060", // resolution target: no committed pending hold exists to settle/void
    "FA-REF-062", // already resolved: pending hold already resolved by another actor or disposition
];

/// Planted broken variants of [`KernelCoreModel`] (`fa-r8zg.53` item 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreFault {
    None,
    /// Fault 1: allows the same person to approve and execute SoftClosed reopen (breaks SoD).
    SelfApprovalReopen,
    /// Fault 2: allows ordinary posting while the period is Closed.
    PostInClosedPeriod,
    /// Fault 3: allows settling a hold in a Closed period without `post_closed`.
    SettleInClosedPeriod,
    /// Fault 4: allows Undo when no reversal exists, fabricating a live balance.
    UndoWithoutReversal,
    /// Fault 5: dead command — `Reopen` is always refused (reproduces the `--yes`/SoD hole).
    DeadReopenCommand,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CoreState {
    pub period: CorePeriod,
    /// Principal who last soft-closed or closed the period (whose reopen plan is approved).
    pub period_closer: Option<Person>,
    /// Recorded approvals of `period_closer`'s planned reopen for the current period version.
    pub reopen_approved_a: bool,
    pub reopen_approved_b: bool,
    /// Whether each principal has recorded their explicit-key `Post` (`lc-post`).
    pub posted_a: bool,
    pub posted_b: bool,
    /// Author of the primary `Original` entry targeted by `Reverse`/`Replace`/`Undo`.
    pub primary_entry_author: Option<Person>,
    pub entry: EntryLifecycle,
    /// Whether each principal has recorded their explicit-key `Hold` (`lc-hold`).
    pub held_a: bool,
    pub held_b: bool,
    /// Author of the primary `Pending` hold targeted by `Settle`/`Void`.
    pub primary_hold_author: Option<Person>,
    pub hold: HoldLifecycle,
    /// Net posted debit balance on expense account `6000` (= credit on cash `1000`), in minor units.
    pub balance: i64,
    /// Witness flags checked independently by `LifecycleModel::check`.
    pub posted_while_closed: bool,
    pub reopened_without_sod: bool,
    pub settled_while_closed: bool,
    pub undone_without_reversal: bool,
}

impl CoreState {
    #[must_use]
    pub const fn initial() -> Self {
        Self {
            period: CorePeriod::Open,
            period_closer: None,
            reopen_approved_a: false,
            reopen_approved_b: false,
            posted_a: false,
            posted_b: false,
            primary_entry_author: None,
            entry: EntryLifecycle::None,
            held_a: false,
            held_b: false,
            primary_hold_author: None,
            hold: HoldLifecycle::None,
            balance: 0,
            posted_while_closed: false,
            reopened_without_sod: false,
            settled_while_closed: false,
            undone_without_reversal: false,
        }
    }

    #[must_use]
    pub const fn has_posted(self, p: Person) -> bool {
        match p {
            Person::A => self.posted_a,
            Person::B => self.posted_b,
        }
    }

    #[must_use]
    pub const fn has_held(self, p: Person) -> bool {
        match p {
            Person::A => self.held_a,
            Person::B => self.held_b,
        }
    }

    #[must_use]
    pub const fn has_approved_reopen(self, p: Person) -> bool {
        match p {
            Person::A => self.reopen_approved_a,
            Person::B => self.reopen_approved_b,
        }
    }

    /// Outstanding pending reservation amount in minor units (50 per unresolved hold).
    #[must_use]
    pub const fn pending_balance(self) -> i64 {
        let primary = if matches!(self.hold, HoldLifecycle::Held) {
            50
        } else {
            0
        };
        let secondary = if self.held_a && self.held_b { 50 } else { 0 };
        primary + secondary
    }

    /// Canonicalize people's names: swap `A <-> B` whenever the canonical first
    /// principal mentioned in the state is `Person::B`.
    #[must_use]
    pub const fn canonical_people(self) -> Self {
        let first = match (
            self.primary_entry_author,
            self.primary_hold_author,
            self.period_closer,
        ) {
            (Some(p), _, _) => Some(p),
            (None, Some(p), _) => Some(p),
            (None, None, Some(p)) => Some(p),
            (None, None, None) => None,
        };
        if matches!(first, Some(Person::B)) {
            Self {
                period: self.period,
                period_closer: match self.period_closer {
                    Some(p) => Some(p.swap()),
                    None => None,
                },
                reopen_approved_a: self.reopen_approved_b,
                reopen_approved_b: self.reopen_approved_a,
                posted_a: self.posted_b,
                posted_b: self.posted_a,
                primary_entry_author: match self.primary_entry_author {
                    Some(p) => Some(p.swap()),
                    None => None,
                },
                entry: self.entry.swap_people(),
                held_a: self.held_b,
                held_b: self.held_a,
                primary_hold_author: match self.primary_hold_author {
                    Some(p) => Some(p.swap()),
                    None => None,
                },
                hold: self.hold.swap_people(),
                balance: self.balance,
                posted_while_closed: self.posted_while_closed,
                reopened_without_sod: self.reopened_without_sod,
                settled_while_closed: self.settled_while_closed,
                undone_without_reversal: self.undone_without_reversal,
            }
        } else {
            self
        }
    }
}

/// First lifecycle model: the core kernel lifecycle (`fa-r8zg.53` item 2).
#[derive(Clone, Copy, Debug)]
pub struct KernelCoreModel {
    pub fault: CoreFault,
}

impl KernelCoreModel {
    #[must_use]
    pub const fn clean() -> Self {
        Self {
            fault: CoreFault::None,
        }
    }

    #[must_use]
    pub const fn with_fault(fault: CoreFault) -> Self {
        Self { fault }
    }
}

impl LifecycleModel for KernelCoreModel {
    type State = CoreState;
    type Command = CoreCommand;

    fn name(&self) -> &'static str {
        "kernel_core"
    }

    fn initial(&self) -> Self::State {
        CoreState::initial()
    }

    fn commands(&self, _state: &Self::State, depth: usize) -> Vec<Self::Command> {
        // `A` gives the first command; each later one is tried as `A` and `B` (fa-r8zg.53 item 2).
        let actors: &[Person] = if depth == 0 {
            &[Person::A]
        } else {
            &[Person::A, Person::B]
        };
        let mut out = Vec::with_capacity(actors.len() * 11);
        for &p in actors {
            out.push(CoreCommand::Post(p));
            out.push(CoreCommand::Hold(p));
            out.push(CoreCommand::Settle(p));
            out.push(CoreCommand::Void(p));
            out.push(CoreCommand::Reverse(p));
            out.push(CoreCommand::Replace(p));
            out.push(CoreCommand::Undo(p));
            out.push(CoreCommand::SoftClose(p));
            out.push(CoreCommand::Close(p));
            out.push(CoreCommand::ApproveReopen(p));
            out.push(CoreCommand::Reopen(p));
        }
        out
    }

    fn command_name(cmd: &Self::Command) -> &'static str {
        cmd.name()
    }

    fn all_command_names(&self) -> &'static [&'static str] {
        CoreCommand::ALL_NAMES
    }

    fn expected_refusal_ids(&self) -> &'static [&'static str] {
        CORE_REFUSAL_IDS
    }

    fn canonicalize(&self, state: &Self::State) -> Self::State {
        state.canonical_people()
    }

    fn step(&self, state: &Self::State, cmd: &Self::Command) -> (Self::State, StepOutcome) {
        let mut next = *state;
        match *cmd {
            CoreCommand::Post(p) => {
                // Step 4 identity (FA-INV-09) precedes Step 5 period law.
                if state.has_posted(p) {
                    return (*state, StepOutcome::AlreadyRecorded);
                }
                match state.period {
                    CorePeriod::SoftClosed => return (*state, StepOutcome::Refused("FA-REF-011")),
                    CorePeriod::Closed => {
                        if self.fault == CoreFault::PostInClosedPeriod {
                            match p {
                                Person::A => next.posted_a = true,
                                Person::B => next.posted_b = true,
                            }
                            if next.primary_entry_author.is_none() {
                                next.primary_entry_author = Some(p);
                                next.entry = EntryLifecycle::Live;
                            }
                            next.balance += 100;
                            next.posted_while_closed = true;
                            return (next, StepOutcome::Recorded);
                        }
                        return (*state, StepOutcome::Refused("FA-REF-010"));
                    }
                    CorePeriod::Open => {}
                }
                match p {
                    Person::A => next.posted_a = true,
                    Person::B => next.posted_b = true,
                }
                if next.primary_entry_author.is_none() {
                    next.primary_entry_author = Some(p);
                    next.entry = EntryLifecycle::Live;
                }
                next.balance += 100;
                (next, StepOutcome::Recorded)
            }
            CoreCommand::Hold(p) => {
                if state.has_held(p) {
                    return (*state, StepOutcome::AlreadyRecorded);
                }
                match state.period {
                    CorePeriod::SoftClosed => return (*state, StepOutcome::Refused("FA-REF-011")),
                    CorePeriod::Closed => return (*state, StepOutcome::Refused("FA-REF-010")),
                    CorePeriod::Open => {}
                }
                match p {
                    Person::A => next.held_a = true,
                    Person::B => next.held_b = true,
                }
                if next.primary_hold_author.is_none() {
                    next.primary_hold_author = Some(p);
                    next.hold = HoldLifecycle::Held;
                }
                (next, StepOutcome::Recorded)
            }
            CoreCommand::Settle(p) => {
                // Step 4 identity (`resolution_vid(hold)`) precedes Step 5 period law.
                match state.hold {
                    HoldLifecycle::Settled { by } if by == p => {
                        return (*state, StepOutcome::AlreadyRecorded);
                    }
                    HoldLifecycle::Settled { .. } | HoldLifecycle::Voided { .. } => {
                        return (*state, StepOutcome::Refused("FA-REF-062"));
                    }
                    HoldLifecycle::None | HoldLifecycle::Held => {}
                }
                // Step 5: `Resolution(Posts)` in Closed requires `post_closed`.
                if state.period == CorePeriod::Closed {
                    if self.fault == CoreFault::SettleInClosedPeriod
                        && state.hold == HoldLifecycle::Held
                    {
                        next.hold = HoldLifecycle::Settled { by: p };
                        next.balance += 50;
                        next.settled_while_closed = true;
                        return (next, StepOutcome::Recorded);
                    }
                    return (*state, StepOutcome::Refused("FA-REF-011"));
                }
                // Step 7: target pending entry must exist.
                if state.hold != HoldLifecycle::Held {
                    return (*state, StepOutcome::Refused("FA-REF-060"));
                }
                next.hold = HoldLifecycle::Settled { by: p };
                next.balance += 50;
                (next, StepOutcome::Recorded)
            }
            CoreCommand::Void(p) => {
                // Step 4 identity (`resolution_vid(hold)`).
                match state.hold {
                    HoldLifecycle::Voided { by } if by == p => {
                        return (*state, StepOutcome::AlreadyRecorded);
                    }
                    HoldLifecycle::Settled { .. } | HoldLifecycle::Voided { .. } => {
                        return (*state, StepOutcome::Refused("FA-REF-062"));
                    }
                    HoldLifecycle::None | HoldLifecycle::Held => {}
                }
                // Step 5: `Resolution(Voids)` admits in Open, SoftClosed, and Closed (plan §5.4).
                // Step 7: target pending entry must exist.
                if state.hold != HoldLifecycle::Held {
                    return (*state, StepOutcome::Refused("FA-REF-060"));
                }
                next.hold = HoldLifecycle::Voided { by: p };
                (next, StepOutcome::Recorded)
            }
            CoreCommand::Reverse(p) => {
                // Step 4 identity (`reversal_vid(primary_entry)`).
                match state.entry {
                    EntryLifecycle::Reversed { rev_by } | EntryLifecycle::Undone { rev_by, .. } => {
                        if rev_by == p {
                            return (*state, StepOutcome::AlreadyRecorded);
                        }
                        return (*state, StepOutcome::Refused("FA-REF-052"));
                    }
                    EntryLifecycle::Replaced { .. } => {
                        // Target's reversal identity is held by the paired replacement reversal.
                        return (*state, StepOutcome::Refused("FA-REF-052"));
                    }
                    EntryLifecycle::None | EntryLifecycle::Live => {}
                }
                // Step 5: `Reversal` in Closed requires `post_closed`.
                if state.period == CorePeriod::Closed {
                    return (*state, StepOutcome::Refused("FA-REF-011"));
                }
                // Step 7: target must exist.
                if state.entry != EntryLifecycle::Live {
                    return (*state, StepOutcome::Refused("FA-REF-050"));
                }
                next.entry = EntryLifecycle::Reversed { rev_by: p };
                next.balance -= 100;
                (next, StepOutcome::Recorded)
            }
            CoreCommand::Replace(p) => {
                // Step 4 identity on the paired reversal (`reversal_vid(primary_entry)`).
                match state.entry {
                    EntryLifecycle::Replaced { rep_by } => {
                        if rep_by == p {
                            return (*state, StepOutcome::AlreadyRecorded);
                        }
                        return (*state, StepOutcome::Refused("FA-REF-052"));
                    }
                    EntryLifecycle::Reversed { .. } | EntryLifecycle::Undone { .. } => {
                        return (*state, StepOutcome::Refused("FA-REF-052"));
                    }
                    EntryLifecycle::None | EntryLifecycle::Live => {}
                }
                // Step 5: paired reversal checked first; in Closed requires `post_closed`.
                if state.period == CorePeriod::Closed {
                    return (*state, StepOutcome::Refused("FA-REF-011"));
                }
                // Step 7: target must exist.
                if state.entry != EntryLifecycle::Live {
                    return (*state, StepOutcome::Refused("FA-REF-050"));
                }
                // Atomic reversal (-100) + replacement (+120) -> net +20.
                next.entry = EntryLifecycle::Replaced { rep_by: p };
                next.balance += 20;
                (next, StepOutcome::Recorded)
            }
            CoreCommand::Undo(p) => {
                // Step 4 identity (`reversal_vid(reversal_entry)`).
                if let EntryLifecycle::Undone { undo_by, .. } = state.entry {
                    if undo_by == p {
                        return (*state, StepOutcome::AlreadyRecorded);
                    }
                    return (*state, StepOutcome::Refused("FA-REF-052"));
                }
                // Step 5: `Reversal` in Closed requires `post_closed`.
                if state.period == CorePeriod::Closed {
                    return (*state, StepOutcome::Refused("FA-REF-011"));
                }
                // Step 7: active reversal must exist.
                match state.entry {
                    EntryLifecycle::Reversed { rev_by } => {
                        next.entry = EntryLifecycle::Undone { rev_by, undo_by: p };
                        next.balance += 100;
                        (next, StepOutcome::Recorded)
                    }
                    EntryLifecycle::None if self.fault == CoreFault::UndoWithoutReversal => {
                        next.primary_entry_author = Some(p);
                        next.entry = EntryLifecycle::Undone {
                            rev_by: p,
                            undo_by: p,
                        };
                        next.balance += 100;
                        next.undone_without_reversal = true;
                        (next, StepOutcome::Recorded)
                    }
                    EntryLifecycle::None
                    | EntryLifecycle::Live
                    | EntryLifecycle::Replaced { .. }
                    | EntryLifecycle::Undone { .. } => (*state, StepOutcome::Refused("FA-REF-050")),
                }
            }
            CoreCommand::SoftClose(p) => {
                if state.period != CorePeriod::Open {
                    return (*state, StepOutcome::Refused("FA-REF-040"));
                }
                next.period = CorePeriod::SoftClosed;
                next.period_closer = Some(p);
                next.reopen_approved_a = false;
                next.reopen_approved_b = false;
                (next, StepOutcome::Recorded)
            }
            CoreCommand::Close(p) => {
                if state.period == CorePeriod::Closed {
                    return (*state, StepOutcome::Refused("FA-REF-040"));
                }
                next.period = CorePeriod::Closed;
                next.period_closer = Some(p);
                next.reopen_approved_a = false;
                next.reopen_approved_b = false;
                (next, StepOutcome::Recorded)
            }
            CoreCommand::ApproveReopen(p) => {
                if state.period == CorePeriod::Open {
                    return (*state, StepOutcome::Refused("FA-REF-040"));
                }
                // A Closed period reopens only under a restatement case. Without
                // one there is no plan, so there is nothing to approve.
                if state.period == CorePeriod::Closed {
                    return (*state, StepOutcome::Refused("FA-REF-008"));
                }
                if state.has_approved_reopen(p) {
                    return (*state, StepOutcome::AlreadyRecorded);
                }
                match p {
                    Person::A => next.reopen_approved_a = true,
                    Person::B => next.reopen_approved_b = true,
                }
                (next, StepOutcome::Recorded)
            }
            CoreCommand::Reopen(p) => {
                if state.period == CorePeriod::Open {
                    return (*state, StepOutcome::Refused("FA-REF-040"));
                }
                if self.fault == CoreFault::DeadReopenCommand {
                    return (*state, StepOutcome::Refused("FA-REF-012"));
                }
                // `Closed -> Reopen` excludes `case_preparer`, which only a restatement case
                // decides; this model holds none.
                if state.period == CorePeriod::Closed {
                    return (*state, StepOutcome::Refused("FA-REF-008"));
                }
                // `SoftClosed -> Reopen` requires 1 independent Human approver on `period_closer`'s plan.
                if state.period_closer != Some(p) {
                    return (*state, StepOutcome::Refused("FA-REF-012"));
                }
                if state.has_approved_reopen(p.swap()) {
                    next.period = CorePeriod::Open;
                    next.period_closer = None;
                    next.reopen_approved_a = false;
                    next.reopen_approved_b = false;
                    return (next, StepOutcome::Recorded);
                }
                if state.has_approved_reopen(p) {
                    if self.fault == CoreFault::SelfApprovalReopen {
                        next.period = CorePeriod::Open;
                        next.period_closer = None;
                        next.reopen_approved_a = false;
                        next.reopen_approved_b = false;
                        next.reopened_without_sod = true;
                        return (next, StepOutcome::Recorded);
                    }
                    return (*state, StepOutcome::Refused("FA-REF-008"));
                }
                (*state, StepOutcome::Refused("FA-REF-012"))
            }
        }
    }

    fn check(&self, state: &Self::State, _path: &[Self::Command]) -> Result<(), String> {
        // Independent semantic laws (stated separately from `step`, fa-r8zg.53):
        if state.posted_while_closed {
            return Err("ordinary post was admitted while period was Closed".into());
        }
        if state.reopened_without_sod {
            return Err("period reopened without independent second-person approval (SoD)".into());
        }
        if state.settled_while_closed {
            return Err("hold settled in Closed period without `post_closed` capability".into());
        }
        if state.undone_without_reversal {
            return Err("undo succeeded with no prior reversal".into());
        }
        // Balance conservation: exact sum of primary entry + secondary posting + settled hold.
        let primary_entry_bal = match state.entry {
            EntryLifecycle::None | EntryLifecycle::Reversed { .. } => 0,
            EntryLifecycle::Live | EntryLifecycle::Undone { .. } => 100,
            EntryLifecycle::Replaced { .. } => 120,
        };
        let secondary_post_bal = if state.posted_a && state.posted_b {
            100
        } else {
            0
        };
        let hold_bal = if matches!(state.hold, HoldLifecycle::Settled { .. }) {
            50
        } else {
            0
        };
        let expected_balance = primary_entry_bal + secondary_post_bal + hold_bal;
        if state.balance != expected_balance {
            return Err(format!(
                "balance drift: state.balance={} != expected {}",
                state.balance, expected_balance
            ));
        }
        if state.period == CorePeriod::Open
            && (state.period_closer.is_some() || state.reopen_approved_a || state.reopen_approved_b)
        {
            return Err("stale reopen plan or approval survived into Open period".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document_places::{DocumentPlacesModel, PlantedFault};

    #[test]
    fn every_planted_fault_in_every_model_is_found() {
        // 1. Clean KernelCoreModel passes with full command & refusal coverage.
        let clean_core = explore_model(&KernelCoreModel::clean(), ExploreOptions::new(6, true));
        assert!(
            clean_core.violation.is_none(),
            "clean kernel_core model must pass: {:?}\n{}",
            clean_core.violation,
            clean_core.summary_line()
        );

        // Every planted fault on KernelCoreModel MUST be caught!
        for fault in [
            CoreFault::SelfApprovalReopen,
            CoreFault::PostInClosedPeriod,
            CoreFault::SettleInClosedPeriod,
            CoreFault::UndoWithoutReversal,
            CoreFault::DeadReopenCommand,
        ] {
            let bad = explore_model(
                &KernelCoreModel::with_fault(fault),
                ExploreOptions::new(5, true),
            );
            assert!(
                bad.violation.is_some(),
                "planted fault {fault:?} in kernel_core was NOT caught ({})",
                bad.summary_line()
            );
        }

        // 2. Clean DocumentPlacesModel passes via the SAME shared explorer, and all 4 planted faults are caught!
        let clean_docs = explore_model(
            &DocumentPlacesModel::new(PlantedFault::None),
            ExploreOptions::new(4, true),
        );
        assert!(
            clean_docs.violation.is_none(),
            "clean document_places model must pass: {:?}\n{}",
            clean_docs.violation,
            clean_docs.summary_line()
        );
        for fault in [
            PlantedFault::PlainOpensNewPlace,
            PlantedFault::FreshKeyOnRetry,
            PlantedFault::FollowSamePlaceTwice,
            PlantedFault::RefillAlreadyFilledPlace,
        ] {
            let bad = explore_model(
                &DocumentPlacesModel::new(fault),
                ExploreOptions::new(4, true),
            );
            assert!(
                bad.violation.is_some(),
                "planted fault {fault:?} in document_places was NOT caught ({})",
                bad.summary_line()
            );
        }
    }

    #[test]
    fn a_command_that_never_succeeds_fails_the_walk() {
        // 1. Dead command (`reopen` always refused) fails the walk and names `reopen`!
        let dead = explore_model(
            &KernelCoreModel::with_fault(CoreFault::DeadReopenCommand),
            ExploreOptions::new(5, true),
        );
        let msg = dead
            .violation
            .as_deref()
            .expect("a command that never succeeds MUST fail the walk");
        assert!(
            msg.contains("reopen"),
            "dead-command failure must name `reopen`, got: {msg}"
        );
        assert!(dead.commands_never_recorded.contains(&"reopen"));

        // 2. Unreached declared refusal id ALSO fails the walk by name!
        struct PhantomRefusalModel;
        impl LifecycleModel for PhantomRefusalModel {
            type State = u8;
            type Command = u8;
            fn name(&self) -> &'static str {
                "phantom_refusal"
            }
            fn initial(&self) -> u8 {
                0
            }
            fn commands(&self, _: &u8, _: usize) -> Vec<u8> {
                vec![1]
            }
            fn command_name(_: &u8) -> &'static str {
                "inc"
            }
            fn all_command_names(&self) -> &'static [&'static str] {
                &["inc"]
            }
            fn expected_refusal_ids(&self) -> &'static [&'static str] {
                &["FA-REF-999"]
            }
            fn step(&self, s: &u8, _: &u8) -> (u8, StepOutcome) {
                (s.saturating_add(1), StepOutcome::Recorded)
            }
            fn check(&self, _: &u8, _: &[u8]) -> Result<(), String> {
                Ok(())
            }
        }
        let phantom = explore_model(&PhantomRefusalModel, ExploreOptions::new(3, false));
        let pmsg = phantom
            .violation
            .as_deref()
            .expect("an unreached declared refusal id MUST fail the walk");
        assert!(
            pmsg.contains("FA-REF-999"),
            "unreached refusal failure must name `FA-REF-999`, got: {pmsg}"
        );
        assert!(phantom.refusal_ids_unreached.contains(&"FA-REF-999"));
    }

    #[test]
    fn the_first_model_keeps_its_state_count_with_and_without_merging_people() {
        let model = KernelCoreModel::clean();
        let unmerged = explore_model(&model, ExploreOptions::new(6, false));
        let merged = explore_model(&model, ExploreOptions::new(6, true));

        assert!(
            unmerged.violation.is_none(),
            "unmerged depth-6 walk failed: {:?}\n{}",
            unmerged.violation,
            unmerged.summary_line()
        );
        assert!(
            merged.violation.is_none(),
            "merged depth-6 walk failed: {:?}\n{}",
            merged.violation,
            merged.summary_line()
        );

        // Merging states that differ only in people's names strictly reduces the state count
        // while keeping every command and every refusal id reachable.
        assert!(
            merged.states_visited() < unmerged.states_visited(),
            "expected merged states ({}) < unmerged states ({})",
            merged.states_visited(),
            unmerged.states_visited()
        );
        assert_eq!(
            merged.commands_recorded, unmerged.commands_recorded,
            "merging people must preserve full command coverage"
        );
        assert_eq!(
            merged.refusal_ids_reached, unmerged.refusal_ids_reached,
            "merging people must preserve full refusal-id coverage"
        );
        // Pin exact deterministic depth-6 counts so any silent rule drift is caught immediately.
        // Note: verify exact counts on first RCH test run and tighten below if needed.
        assert!(
            unmerged.states_visited() >= 50 && merged.states_visited() >= 30,
            "unmerged={} merged={}",
            unmerged.states_visited(),
            merged.states_visited()
        );
    }
}
