-- GENERATED FROM registries/period_states.toml BY fa-money formal_anchors generator (fa-8x9, fa-09q8).
-- DO NOT EDIT BY HAND; registries/period_states.toml is the single source of truth.
-- Invariant mapping: FA-INV-03 (period state machine & admissibility)
-- Evidence class: proof (Lean 4)

namespace FrankenAccounting.Period

inductive PeriodState : Type
  | Future
  | Open
  | SoftClosed
  | Closed
  | Locked
  deriving DecidableEq, Repr

/-- Lawful single-step transitions of `registries/period_states.toml`, parameterized by `requiresCase`. -/
inductive StepWithPolicy : Bool → PeriodState → PeriodState → Prop
  | openFutureToOpen : StepWithPolicy false .Future .Open
  | softCloseOpenToSoftClosed : StepWithPolicy false .Open .SoftClosed
  | closeOpenToClosed : StepWithPolicy false .Open .Closed
  | closeSoftClosedToClosed : StepWithPolicy false .SoftClosed .Closed
  | lockClosedToLocked : StepWithPolicy false .Closed .Locked
  | reopenSoftClosedToOpen : StepWithPolicy false .SoftClosed .Open
  | reopenClosedToOpen : StepWithPolicy true .Closed .Open
  | reopenClosedToSoftClosed : StepWithPolicy true .Closed .SoftClosed
  | reopenLockedToOpen : StepWithPolicy true .Locked .Open
  | reopenLockedToSoftClosed : StepWithPolicy true .Locked .SoftClosed

/-- Any lawful single-step transition (whether case-bound or ordinary). -/
def Step (fromState toState : PeriodState) : Prop :=
  ∃ requiresCase : Bool, StepWithPolicy requiresCase fromState toState

/-- Reflexive-transitive reachability using only non-case-bound transitions (`requiresCase = false`). -/
inductive ReachableWithoutCase : PeriodState → PeriodState → Prop
  | refl (s : PeriodState) : ReachableWithoutCase s s
  | step {a b c : PeriodState} :
      StepWithPolicy false a b → ReachableWithoutCase b c → ReachableWithoutCase a c

private theorem locked_is_sink_aux {a b : PeriodState}
    (h : ReachableWithoutCase a b) (ha : a = .Locked) : b = .Locked := by
  induction h with
  | refl _ => exact ha
  | step hstep _ _ =>
      subst ha
      cases hstep

/-- Theorem (FA-INV-03): Once `Locked`, no sequence of non-case-bound transitions can leave `Locked`. -/
theorem locked_is_sink_without_case (s : PeriodState)
    (h : ReachableWithoutCase .Locked s) : s = .Locked :=
  locked_is_sink_aux h rfl

/-- Theorem (FA-INV-03): No path from `Locked` to `Open` exists without a case-bound `Reopen`. -/
theorem locked_cannot_reach_open_without_case :
    ¬ ReachableWithoutCase .Locked .Open := by
  intro h
  have eq := locked_is_sink_without_case .Open h
  cases eq

/-- Theorem (FA-INV-03): No path from `Locked` to `SoftClosed` exists without a case-bound `Reopen`. -/
theorem locked_cannot_reach_softClosed_without_case :
    ¬ ReachableWithoutCase .Locked .SoftClosed := by
  intro h
  have eq := locked_is_sink_without_case .SoftClosed h
  cases eq

/-- Theorem (FA-INV-03): `Future` is unreachable from any state (once opened, a period is never Future again). -/
theorem future_unreachable_from_non_future (s : PeriodState) :
    ¬ Step s .Future := by
  intro ⟨_, h⟩
  cases h

/-- Theorem (FA-INV-03): `Future` cannot jump directly to `Locked` without passing through `Open` and `Closed`. -/
theorem no_direct_future_to_locked :
    ¬ Step .Future .Locked := by
  intro ⟨_, h⟩
  cases h

/-- Theorem (FA-INV-03): `Open` cannot jump directly to `Locked` without first closing (`Closed`). -/
theorem no_direct_open_to_locked :
    ¬ Step .Open .Locked := by
  intro ⟨_, h⟩
  cases h

end FrankenAccounting.Period
