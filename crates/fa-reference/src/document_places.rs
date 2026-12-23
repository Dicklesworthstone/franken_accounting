//! Exhaustive state-space model of document-number places, exceptions,
//! reversals, replacements, and retries (`fa-r8zg.38`, item 3).
//!
//! Boundary: pure `std` (zero engine imports).
//!
//! A document number owns an ordered sequence of *places*. Each place holds at
//! most one live entry:
//! - `Plain`: claims place 0 once; subsequent plain calls refuse (except an
//!   exact retry by the same actor, which returns the original entry and notes
//!   whether it was reversed).
//! - `InAdditionTo(entry)`: opens one new place following the place containing
//!   `entry`. Each place can be followed **at most once**, by anyone, and only
//!   while non-empty. Its idempotency key binds the immutable first entry of
//!   the followed place, so late retries stay safe even after replacements.
//! - `AfterReversal(rev)`: fills the empty place cleared by `rev`, at most
//!   once. Its idempotency key binds `rev`.
//! - `Replace(entry)`: keeps the exact same place (live entry swaps to the
//!   replacement; the place's first entry stays fixed).
//! - `Reverse(entry)`: empties the place holding `entry`, recording the
//!   reversal id on that place.
//! - `UndoReversal(rev)`: restores the entry into its place iff the place is
//!   still empty (refused once refilled).

use std::collections::BTreeMap;

use crate::lifecycle::{ExploreOptions, LifecycleModel, StepOutcome, explore_model};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Actor {
    Alice,
    Bob,
}

impl Actor {
    #[must_use]
    pub const fn swap(self) -> Self {
        match self {
            Self::Alice => Self::Bob,
            Self::Bob => Self::Alice,
        }
    }
}

/// Logical command executed against one document number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Command {
    Plain(Actor),
    InAdditionTo { actor: Actor, target: u8 },
    AfterReversal { actor: Actor, reversal: u8 },
    Replace { actor: Actor, target: u8 },
    Reverse { actor: Actor, target: u8 },
    UndoReversal { actor: Actor, reversal: u8 },
}

/// Planted faults used to prove the model catches every broken variant (`fa-r8zg.38`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlantedFault {
    None,
    /// Fault 1: a second person's plain call opens a new place without naming an earlier entry.
    PlainOpensNewPlace,
    /// Fault 2: retrying an earlier command mints a fresh entry instead of returning the recorded outcome.
    FreshKeyOnRetry,
    /// Fault 3: two actors can each open a new place following the same existing place.
    FollowSamePlaceTwice,
    /// Fault 4: `AfterReversal` succeeds even after another entry already refilled that place.
    RefillAlreadyFilledPlace,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place {
    /// Immutable entry id that first occupied this place (used in `--in-addition-to` retry keys).
    pub first_entry: u8,
    /// Currently live entry id in this place, if any.
    pub live_entry: Option<u8>,
    /// Index of the child place opened via `--in-addition-to` from this place, if any.
    pub followed_by: Option<u8>,
    /// Reversal entry id that most recently emptied this place (cleared when refilled).
    pub emptied_by: Option<u8>,
    /// Every entry id that has ever lived in this place (original, replacements, refills, undos).
    pub history: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReversalRecord {
    pub reversal_id: u8,
    pub place_idx: u8,
    pub target_entry: u8,
    pub consumed_by_refill_or_undo: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum IdemKey {
    Plain(Actor),
    InAdditionTo(Actor, u8),
    AfterReversal(Actor, u8),
    Replace(Actor, u8),
    Reverse(Actor, u8),
    UndoReversal(Actor, u8),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Committed {
        entry_id: u8,
        place_idx: u8,
    },
    Retry {
        entry_id: u8,
        was_reversed_by: Option<u8>,
    },
    Refused(&'static str),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DocumentState {
    pub next_entry_id: u8,
    pub places: Vec<Place>,
    pub reversals: BTreeMap<u8, ReversalRecord>,
    idem_outcomes: BTreeMap<IdemKey, u8>,
    /// Count of places opened via plain calls (must be <= 1 in every honest execution).
    pub unasked_plain_places: u8,
    /// Count of duplicate live entries inside one place (must be 0).
    pub double_live_in_place: u8,
    /// Count of places followed more than once (must be 0).
    pub double_follow_count: u8,
}

impl DocumentState {
    #[must_use]
    pub fn initial() -> Self {
        Self {
            next_entry_id: 1,
            places: Vec::new(),
            reversals: BTreeMap::new(),
            idem_outcomes: BTreeMap::new(),
            unasked_plain_places: 0,
            double_live_in_place: 0,
            double_follow_count: 0,
        }
    }

    fn place_of_entry(&self, entry_id: u8) -> Option<usize> {
        self.places
            .iter()
            .position(|p| p.history.contains(&entry_id))
    }

    fn reversal_of_entry(&self, entry_id: u8) -> Option<u8> {
        self.reversals
            .values()
            .find(|r| r.target_entry == entry_id)
            .map(|r| r.reversal_id)
    }

    fn idem_key(&self, cmd: Command) -> Option<IdemKey> {
        Some(match cmd {
            Command::Plain(actor) => IdemKey::Plain(actor),
            Command::InAdditionTo { actor, target } => {
                let p = self.place_of_entry(target)?;
                IdemKey::InAdditionTo(actor, self.places[p].first_entry)
            }
            Command::AfterReversal { actor, reversal } => IdemKey::AfterReversal(actor, reversal),
            Command::Replace { actor, target } => IdemKey::Replace(actor, target),
            Command::Reverse { actor, target } => IdemKey::Reverse(actor, target),
            Command::UndoReversal { actor, reversal } => IdemKey::UndoReversal(actor, reversal),
        })
    }

    /// Apply `cmd` under `fault`, mutating `self` only on a fresh commit.
    pub fn apply(&mut self, cmd: Command, fault: PlantedFault) -> Outcome {
        if fault != PlantedFault::FreshKeyOnRetry
            && let Some(key) = self.idem_key(cmd)
            && let Some(&entry_id) = self.idem_outcomes.get(&key)
        {
            return Outcome::Retry {
                entry_id,
                was_reversed_by: self.reversal_of_entry(entry_id),
            };
        }

        match cmd {
            Command::Plain(actor) => {
                if self.places.is_empty() {
                    let id = self.alloc_id();
                    self.places.push(Place {
                        first_entry: id,
                        live_entry: Some(id),
                        followed_by: None,
                        emptied_by: None,
                        history: vec![id],
                    });
                    self.idem_outcomes.insert(IdemKey::Plain(actor), id);
                    self.unasked_plain_places = self.unasked_plain_places.saturating_add(1);
                    Outcome::Committed {
                        entry_id: id,
                        place_idx: 0,
                    }
                } else if fault == PlantedFault::PlainOpensNewPlace {
                    let id = self.alloc_id();
                    let idx = u8::try_from(self.places.len()).unwrap_or(u8::MAX);
                    self.places.push(Place {
                        first_entry: id,
                        live_entry: Some(id),
                        followed_by: None,
                        emptied_by: None,
                        history: vec![id],
                    });
                    self.idem_outcomes.insert(IdemKey::Plain(actor), id);
                    self.unasked_plain_places = self.unasked_plain_places.saturating_add(1);
                    Outcome::Committed {
                        entry_id: id,
                        place_idx: idx,
                    }
                } else {
                    Outcome::Refused("document number already claimed")
                }
            }
            Command::InAdditionTo { actor, target } => {
                let Some(pidx) = self.place_of_entry(target) else {
                    return Outcome::Refused("unknown target entry");
                };
                if self.places[pidx].live_entry.is_none() {
                    return Outcome::Refused("named place is empty; use --after-reversal");
                }
                if self.places[pidx].followed_by.is_some()
                    && fault != PlantedFault::FollowSamePlaceTwice
                {
                    return Outcome::Refused("named place already followed");
                }
                if self.places[pidx].followed_by.is_some() {
                    self.double_follow_count = self.double_follow_count.saturating_add(1);
                }
                let first_entry = self.places[pidx].first_entry;
                let id = self.alloc_id();
                let new_idx = u8::try_from(self.places.len()).unwrap_or(u8::MAX);
                self.places[pidx].followed_by = Some(new_idx);
                self.places.push(Place {
                    first_entry: id,
                    live_entry: Some(id),
                    followed_by: None,
                    emptied_by: None,
                    history: vec![id],
                });
                self.idem_outcomes
                    .insert(IdemKey::InAdditionTo(actor, first_entry), id);
                Outcome::Committed {
                    entry_id: id,
                    place_idx: new_idx,
                }
            }
            Command::AfterReversal { actor, reversal } => {
                let Some(&rev) = self.reversals.get(&reversal) else {
                    return Outcome::Refused("unknown reversal entry");
                };
                let pidx = usize::from(rev.place_idx);
                let already_filled = self.places[pidx].live_entry.is_some()
                    || rev.consumed_by_refill_or_undo
                    || self.places[pidx].emptied_by != Some(reversal);
                if already_filled && fault != PlantedFault::RefillAlreadyFilledPlace {
                    return Outcome::Refused("place already filled or reversal already used");
                }
                if self.places[pidx].live_entry.is_some() {
                    self.double_live_in_place = self.double_live_in_place.saturating_add(1);
                }
                let id = self.alloc_id();
                self.places[pidx].live_entry = Some(id);
                self.places[pidx].emptied_by = None;
                self.places[pidx].history.push(id);
                if let Some(rec) = self.reversals.get_mut(&reversal) {
                    rec.consumed_by_refill_or_undo = true;
                }
                self.idem_outcomes
                    .insert(IdemKey::AfterReversal(actor, reversal), id);
                Outcome::Committed {
                    entry_id: id,
                    place_idx: rev.place_idx,
                }
            }
            Command::Replace { actor, target } => {
                let Some(pidx) = self.place_of_entry(target) else {
                    return Outcome::Refused("unknown target entry");
                };
                if self.places[pidx].live_entry != Some(target) {
                    return Outcome::Refused("target entry is not live");
                }
                let id = self.alloc_id();
                self.places[pidx].live_entry = Some(id);
                self.places[pidx].history.push(id);
                self.idem_outcomes
                    .insert(IdemKey::Replace(actor, target), id);
                Outcome::Committed {
                    entry_id: id,
                    place_idx: u8::try_from(pidx).unwrap_or(u8::MAX),
                }
            }
            Command::Reverse { actor, target } => {
                let Some(pidx) = self.place_of_entry(target) else {
                    return Outcome::Refused("unknown target entry");
                };
                if self.places[pidx].live_entry != Some(target) {
                    return Outcome::Refused("target entry is not live");
                }
                let id = self.alloc_id();
                self.places[pidx].live_entry = None;
                self.places[pidx].emptied_by = Some(id);
                self.reversals.insert(
                    id,
                    ReversalRecord {
                        reversal_id: id,
                        place_idx: u8::try_from(pidx).unwrap_or(u8::MAX),
                        target_entry: target,
                        consumed_by_refill_or_undo: false,
                    },
                );
                self.idem_outcomes
                    .insert(IdemKey::Reverse(actor, target), id);
                Outcome::Committed {
                    entry_id: id,
                    place_idx: u8::try_from(pidx).unwrap_or(u8::MAX),
                }
            }
            Command::UndoReversal { actor, reversal } => {
                let Some(&rev) = self.reversals.get(&reversal) else {
                    return Outcome::Refused("unknown reversal entry");
                };
                let pidx = usize::from(rev.place_idx);
                if self.places[pidx].live_entry.is_some()
                    || rev.consumed_by_refill_or_undo
                    || self.places[pidx].emptied_by != Some(reversal)
                {
                    return Outcome::Refused("place already filled");
                }
                let id = self.alloc_id();
                self.places[pidx].live_entry = Some(id);
                self.places[pidx].emptied_by = None;
                self.places[pidx].history.push(id);
                if let Some(rec) = self.reversals.get_mut(&reversal) {
                    rec.consumed_by_refill_or_undo = true;
                }
                self.idem_outcomes
                    .insert(IdemKey::UndoReversal(actor, reversal), id);
                Outcome::Committed {
                    entry_id: id,
                    place_idx: rev.place_idx,
                }
            }
        }
    }

    fn alloc_id(&mut self) -> u8 {
        let id = self.next_entry_id;
        self.next_entry_id = self.next_entry_id.saturating_add(1);
        id
    }
}

impl DocumentState {
    /// Canonicalize actor names (`Alice` <-> `Bob`) so states differing only in
    /// which person acted first collapse into one canonical representative.
    #[must_use]
    pub fn canonical_actors(&self) -> Self {
        let first_actor = self.idem_outcomes.keys().next().map(|k| match *k {
            IdemKey::Plain(a)
            | IdemKey::InAdditionTo(a, _)
            | IdemKey::AfterReversal(a, _)
            | IdemKey::Replace(a, _)
            | IdemKey::Reverse(a, _)
            | IdemKey::UndoReversal(a, _) => a,
        });
        if first_actor != Some(Actor::Bob) {
            return self.clone();
        }
        let mut out = self.clone();
        out.idem_outcomes = self
            .idem_outcomes
            .iter()
            .map(|(k, &v)| {
                let swapped = match *k {
                    IdemKey::Plain(a) => IdemKey::Plain(a.swap()),
                    IdemKey::InAdditionTo(a, t) => IdemKey::InAdditionTo(a.swap(), t),
                    IdemKey::AfterReversal(a, r) => IdemKey::AfterReversal(a.swap(), r),
                    IdemKey::Replace(a, t) => IdemKey::Replace(a.swap(), t),
                    IdemKey::Reverse(a, t) => IdemKey::Reverse(a.swap(), t),
                    IdemKey::UndoReversal(a, r) => IdemKey::UndoReversal(a.swap(), r),
                };
                (swapped, v)
            })
            .collect();
        out
    }
}

/// Shared-explorer lifecycle model for `fa-r8zg.38` (`DocumentPlacesModel`).
#[derive(Clone, Copy, Debug)]
pub struct DocumentPlacesModel {
    pub fault: PlantedFault,
}

impl DocumentPlacesModel {
    #[must_use]
    pub const fn new(fault: PlantedFault) -> Self {
        Self { fault }
    }
}

impl Command {
    pub const ALL_NAMES: &'static [&'static str] = &[
        "plain",
        "in_addition_to",
        "after_reversal",
        "replace",
        "reverse",
        "undo_reversal",
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Plain(_) => "plain",
            Self::InAdditionTo { .. } => "in_addition_to",
            Self::AfterReversal { .. } => "after_reversal",
            Self::Replace { .. } => "replace",
            Self::Reverse { .. } => "reverse",
            Self::UndoReversal { .. } => "undo_reversal",
        }
    }
}

const DOC_PLACE_REFUSALS: &[&str] = &[
    "document number already claimed",
    "named place is empty; use --after-reversal",
    "named place already followed",
    "place already filled or reversal already used",
];

impl LifecycleModel for DocumentPlacesModel {
    type State = DocumentState;
    type Command = Command;

    fn name(&self) -> &'static str {
        "document_places"
    }

    fn initial(&self) -> Self::State {
        DocumentState::initial()
    }

    fn commands(&self, state: &Self::State, depth: usize) -> Vec<Self::Command> {
        let actors: &[Actor] = if depth == 0 {
            &[Actor::Alice]
        } else {
            &[Actor::Alice, Actor::Bob]
        };
        let mut candidates = Vec::new();
        for &actor in actors {
            candidates.push(Command::Plain(actor));
            for place in &state.places {
                if let Some(live) = place.live_entry {
                    candidates.push(Command::InAdditionTo {
                        actor,
                        target: live,
                    });
                    candidates.push(Command::Replace {
                        actor,
                        target: live,
                    });
                    candidates.push(Command::Reverse {
                        actor,
                        target: live,
                    });
                } else {
                    // Probe `--in-addition-to` on an empty place so its refusal is exercised.
                    candidates.push(Command::InAdditionTo {
                        actor,
                        target: place.first_entry,
                    });
                }
                if place.first_entry != place.live_entry.unwrap_or(0) && place.live_entry.is_some()
                {
                    candidates.push(Command::InAdditionTo {
                        actor,
                        target: place.first_entry,
                    });
                }
            }
            for &rev_id in state.reversals.keys() {
                candidates.push(Command::AfterReversal {
                    actor,
                    reversal: rev_id,
                });
                candidates.push(Command::UndoReversal {
                    actor,
                    reversal: rev_id,
                });
            }
        }
        candidates
    }

    fn command_name(cmd: &Self::Command) -> &'static str {
        cmd.name()
    }

    fn all_command_names(&self) -> &'static [&'static str] {
        Command::ALL_NAMES
    }

    fn expected_refusal_ids(&self) -> &'static [&'static str] {
        DOC_PLACE_REFUSALS
    }

    fn canonicalize(&self, state: &Self::State) -> Self::State {
        state.canonical_actors()
    }

    fn step(&self, state: &Self::State, cmd: &Self::Command) -> (Self::State, StepOutcome) {
        let mut next = state.clone();
        match next.apply(*cmd, self.fault) {
            Outcome::Committed { .. } => (next, StepOutcome::Recorded),
            Outcome::Retry { .. } => (state.clone(), StepOutcome::AlreadyRecorded),
            Outcome::Refused(code) => (state.clone(), StepOutcome::Refused(code)),
        }
    }

    fn check(&self, state: &Self::State, path: &[Self::Command]) -> Result<(), String> {
        // Invariant 1: place integrity.
        if state.unasked_plain_places > 1 {
            return Err(format!(
                "document became live twice without naming the first entry (plain_places={})",
                state.unasked_plain_places
            ));
        }
        if state.double_live_in_place > 0 {
            return Err("a single place held two live entries".into());
        }
        if state.double_follow_count > 0 {
            return Err("a single place was followed twice by --in-addition-to".into());
        }

        // Invariant 2: every earlier committed command retries idempotently.
        for &prev_cmd in path {
            let mut probe = state.clone();
            match probe.apply(prev_cmd, self.fault) {
                Outcome::Retry { .. } => {
                    if probe != *state {
                        return Err(format!("retry of {prev_cmd:?} mutated state"));
                    }
                }
                other => {
                    return Err(format!(
                        "retry of {prev_cmd:?} returned {other:?} instead of Retry"
                    ));
                }
            }
        }

        // Invariant 3: every currently emptied place can be refilled via AfterReversal.
        for place in &state.places {
            if place.live_entry.is_none()
                && let Some(rev_id) = place.emptied_by
            {
                let mut probe = state.clone();
                let outcome = probe.apply(
                    Command::AfterReversal {
                        actor: Actor::Bob,
                        reversal: rev_id,
                    },
                    self.fault,
                );
                if !matches!(outcome, Outcome::Committed { .. } | Outcome::Retry { .. }) {
                    return Err(format!(
                        "empty place emptied by reversal {rev_id} could not be refilled: {outcome:?}"
                    ));
                }
            }
        }

        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplorationSummary {
    pub states_visited: usize,
    pub violation: Option<String>,
}

/// Exhaustively explore every command order up to `max_depth` through the
/// shared [`crate::lifecycle::explore_model`] engine (`fa-r8zg.38` + `fa-r8zg.53`).
#[must_use]
pub fn explore(max_depth: usize, fault: PlantedFault) -> ExplorationSummary {
    let model = DocumentPlacesModel::new(fault);
    let graph = explore_model(
        &model,
        ExploreOptions {
            max_depth,
            merge_people: true,
            require_full_coverage: fault == PlantedFault::None,
        },
    );
    ExplorationSummary {
        states_visited: graph.states_visited(),
        violation: graph.violation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_order_of_commands_makes_a_document_live_twice_unasked() {
        // Explore all orders of up to 5 commands across two principals (thousands of
        // distinct reachable states, fast in debug builds) and verify zero violations.
        let clean = explore(5, PlantedFault::None);
        assert!(
            clean.states_visited >= 100,
            "model must explore a rich state space, visited {}",
            clean.states_visited
        );
        assert!(
            clean.violation.is_none(),
            "honest model violated invariant after {} states: {:?}",
            clean.states_visited,
            clean.violation
        );

        // All four planted faults named by fa-r8zg.38 must be caught.
        for fault in [
            PlantedFault::PlainOpensNewPlace,
            PlantedFault::FreshKeyOnRetry,
            PlantedFault::FollowSamePlaceTwice,
            PlantedFault::RefillAlreadyFilledPlace,
        ] {
            let bad = explore(4, fault);
            assert!(
                bad.violation.is_some(),
                "planted fault {fault:?} was NOT caught after {} states",
                bad.states_visited
            );
        }

        // Direct scenario verification: a second shipment opened by Alice retries
        // safely even after Bob replaces the first entry in place 0.
        let mut s = DocumentState::initial();
        let Outcome::Committed { entry_id: e1, .. } =
            s.apply(Command::Plain(Actor::Alice), PlantedFault::None)
        else {
            panic!("first post must commit");
        };
        let add_cmd = Command::InAdditionTo {
            actor: Actor::Alice,
            target: e1,
        };
        let Outcome::Committed { entry_id: e2, .. } = s.apply(add_cmd, PlantedFault::None) else {
            panic!("in-addition-to must commit");
        };
        let Outcome::Committed { entry_id: e3, .. } = s.apply(
            Command::Replace {
                actor: Actor::Bob,
                target: e1,
            },
            PlantedFault::None,
        ) else {
            panic!("replace must commit");
        };
        // Retry with original target e1 OR replaced target e3 both resolve to e2!
        assert_eq!(
            s.apply(add_cmd, PlantedFault::None),
            Outcome::Retry {
                entry_id: e2,
                was_reversed_by: None
            }
        );
        assert_eq!(
            s.apply(
                Command::InAdditionTo {
                    actor: Actor::Alice,
                    target: e3
                },
                PlantedFault::None
            ),
            Outcome::Retry {
                entry_id: e2,
                was_reversed_by: None
            }
        );
    }
}
