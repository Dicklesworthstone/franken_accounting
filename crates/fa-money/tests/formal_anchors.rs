//! Formal-anchor verification checks (`fa-8x9`, `fa-09q8`, plan §6.7, §16.7).
//! What they check:
//! 1. `formal/lean/FrankenAccounting/RoundingLaws.lean` equals the text generated from
//!    `registries/rounding_laws.toml`, including executable Euclidean rounding definitions and
//!    error-bound theorems; a planted weakening of the half-ULP bound fails the diff.
//! 2. `formal/lean/FrankenAccounting/Period.lean` equals the text generated from
//!    `registries/period_states.toml`; planting a non-case-bound `Locked -> Open` transition
//!    breaks both the generated-file diff and the reachability invariant.
//! 3. `FA-ART-LEAN-01` passes on-disk BLAKE3 + schema store verification and its kernel-queried
//!    theorem inventory covers all 7 live Lean proof lanes (`FA-PROOF-01..07`) and `FA-INV-06.proofs`
//!    with zero `sorry` and zero `Classical.choice`.
//! 4. The Lean sources contain no `sorry`/`admit` text, and the Rust implementations satisfy
//!    concrete vectors for the properties the Lean files state.
//! 5. `FA-ART-TLC-01..04` pass on-disk BLAKE3 + schema store verification and their recorded
//!    `spec_sha256` / `cfg_sha256` digests match the live `.tla` and `.cfg` files in `formal/tla/`
//!    for all 4 live TLA+ lanes (`FA-MODEL-01..04`, bounded specification checks only — not Rust
//!    implementation proofs; trace validation is tracked in `fa-apde`).
//! 6. Each TLA+ spec in `formal/tla/` declares a specification and states its bounds, and an
//!    in-test Rust model of the two-phase hold explores its reachable states and catches a missing
//!    identity guard.
//!
//! Live Lean 4 kernel execution runs via `bash scripts/check.sh --lean-proofs` (`scripts/lean_proofs.py`),
//! and live TLC model checking runs via `scripts/check.sh --tlc-models` (`fa-dj6j`).

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, VecDeque};
use std::path::Path;

use fa_money::{Amount, RoundingLaw, UnitId, largest_remainder};
use fa_registry::Registries;
use fa_registry::evidence_artifacts::{ArtifactWitness, EvidenceArtifacts};
use fa_registry::g0::ProofLanes;
use fa_registry::invariants::{Invariants, Status};

const ROUNDING_LAWS_LEAN: &str =
    include_str!("../../../formal/lean/FrankenAccounting/RoundingLaws.lean");
const AMOUNT_LEAN: &str = include_str!("../../../formal/lean/FrankenAccounting/Amount.lean");
const ALLOCATION_LEAN: &str =
    include_str!("../../../formal/lean/FrankenAccounting/Allocation.lean");
const SUPERSESSION_LEAN: &str =
    include_str!("../../../formal/lean/FrankenAccounting/Supersession.lean");
const PERIOD_LEAN: &str = include_str!("../../../formal/lean/FrankenAccounting/Period.lean");
const BITEMPORAL_LEAN: &str =
    include_str!("../../../formal/lean/FrankenAccounting/Bitemporal.lean");
const ESCROW_LEAN: &str = include_str!("../../../formal/lean/FrankenAccounting/Escrow.lean");
const PERIOD_STATES_TOML: &str = include_str!("../../../registries/period_states.toml");

/// Generate the Lean 4 `RoundingLaws.lean` module directly from `registries/rounding_laws.toml`.
fn generate_rounding_laws_lean(half_ulp_multiplier: u32) -> String {
    let registries = Registries::embedded().expect("embedded registries load");
    let mut out = String::new();
    out.push_str(
        "-- GENERATED FROM registries/rounding_laws.toml BY fa-money formal_anchors generator (fa-8x9, fa-09q8).\n\
         -- DO NOT EDIT BY HAND; registries/rounding_laws.toml is the single source of truth.\n\
         -- Invariant mapping: FA-INV-06 (rounding and residual bounds)\n\
         -- Evidence class: proof (Lean 4)\n\n\
         namespace FrankenAccounting.RoundingLaws\n\n\
         inductive RoundingLaw : Type\n",
    );
    for row in &registries.rounding_laws {
        out.push_str(&format!(
            "  | {} -- id = {}: {}\n",
            row.name, row.id, row.definition
        ));
    }
    out.push_str("  deriving DecidableEq, Repr\n\ndef lawId : RoundingLaw → Nat\n");
    for row in &registries.rounding_laws {
        out.push_str(&format!("  | .{} => {}\n", row.name, row.id));
    }
    out.push_str("\ndef isHalfRounding : RoundingLaw → Bool\n");
    for row in &registries.rounding_laws {
        let is_half = row.name.starts_with("Half");
        out.push_str(&format!("  | .{} => {is_half}\n", row.name));
    }
    let lhs = if half_ulp_multiplier == 1 {
        "Int.natAbs residual".to_string()
    } else {
        format!("{half_ulp_multiplier} * Int.natAbs residual")
    };
    out.push_str(&format!(
        "\n/-- Half-ULP error bound predicate for nearest-neighbour laws (id 1..5): 2 * |r| ≤ d. -/\n\
         def satisfiesHalfUlpBound (residual divisor : Int) : Prop :=\n\
         \x20 0 < divisor ∧ {lhs} ≤ Int.natAbs divisor\n\n\
         /-- Directed-ULP error bound predicate for directed laws (id 6..9): |r| < d. -/\n\
         def satisfiesDirectedUlpBound (residual divisor : Int) : Prop :=\n\
         \x20 0 < divisor ∧ Int.natAbs residual < Int.natAbs divisor\n\n\
         /-- Exact division decomposition conservation: q * d + r = n. -/\n\
         theorem decomposition_conserves_numerator (n d q : Int) :\n\
         \x20   let r := n - q * d\n\
         \x20   q * d + r = n := by\n\
         \x20 intro r\n\
         \x20 omega\n\n"
    ));
    out.push_str(
        "/-- Executable integer division rounding for all nine registered laws over `d > 0`,\n\
         \x20   defined via Euclidean quotient `q = Int.ediv n d` and remainder `r = Int.emod n d`\n\
         \x20   (`d * q + r = n`, `0 ≤ r < d`). -/\n\
         def roundDiv (law : RoundingLaw) (n d : Int) : Int :=\n\
         \x20 let q := Int.ediv n d\n\
         \x20 let r := Int.emod n d\n\
         \x20 match law with\n\
         \x20 | .HalfUp =>\n\
         \x20     if 2 * r ≥ d then q + 1 else q\n\
         \x20 | .HalfDown =>\n\
         \x20     if 2 * r > d then q + 1 else q\n\
         \x20 | .HalfEven =>\n\
         \x20     if 2 * r > d then q + 1\n\
         \x20     else if 2 * r < d then q\n\
         \x20     else if Int.emod q 2 = 0 then q else q + 1\n\
         \x20 | .HalfAwayFromZero =>\n\
         \x20     if 2 * r > d then q + 1\n\
         \x20     else if 2 * r < d then q\n\
         \x20     else if n ≥ 0 then q + 1 else q\n\
         \x20 | .HalfTowardZero =>\n\
         \x20     if 2 * r > d then q + 1\n\
         \x20     else if 2 * r < d then q\n\
         \x20     else if n ≥ 0 then q else q + 1\n\
         \x20 | .Ceiling =>\n\
         \x20     if r = 0 then q else q + 1\n\
         \x20 | .Floor =>\n\
         \x20     q\n\
         \x20 | .TowardZero =>\n\
         \x20     if n ≥ 0 then q else if r = 0 then q else q + 1\n\
         \x20 | .AwayFromZero =>\n\
         \x20     if n ≥ 0 then (if r = 0 then q else q + 1) else q\n\n\
         /-- Theorem (FA-INV-06): Every half-family law satisfies `2 * |n - roundDiv(law, n, d) * d| ≤ d`\n\
         \x20   for all integers `n` and positive divisors `d`. -/\n\
         theorem half_laws_satisfy_half_ulp_bound (law : RoundingLaw) (n d : Int)\n\
         \x20   (hd : 0 < d) (hh : isHalfRounding law = true) :\n\
         \x20   satisfiesHalfUlpBound (n - roundDiv law n d * d) d := by\n\
         \x20 have hne : d ≠ 0 := by omega\n\
         \x20 have hdiv : d * Int.ediv n d + Int.emod n d = n := Int.ediv_add_emod n d\n\
         \x20 have hnn : 0 ≤ Int.emod n d := Int.emod_nonneg n hne\n\
         \x20 have hlt : Int.emod n d < d := Int.emod_lt_of_pos n hd\n\
         \x20 have hcomm : Int.ediv n d * d = d * Int.ediv n d := Int.mul_comm (Int.ediv n d) d\n\
         \x20 have hplus : (Int.ediv n d + 1) * d = d * Int.ediv n d + d := by\n\
         \x20   rw [Int.add_mul, Int.one_mul, hcomm]\n\
         \x20 unfold satisfiesHalfUlpBound roundDiv\n\
         \x20 refine ⟨hd, ?_⟩\n\
         \x20 cases law <;> simp [isHalfRounding] at hh ⊢\n\
         \x20 · split <;> omega\n\
         \x20 · split <;> omega\n\
         \x20 · split\n\
         \x20   · omega\n\
         \x20   · split\n\
         \x20     · omega\n\
         \x20     · split <;> omega\n\
         \x20 · split\n\
         \x20   · omega\n\
         \x20   · split\n\
         \x20     · omega\n\
         \x20     · split <;> omega\n\
         \x20 · split\n\
         \x20   · omega\n\
         \x20   · split\n\
         \x20     · omega\n\
         \x20     · split <;> omega\n\n\
         /-- Theorem (FA-INV-06): Every directed law satisfies `|n - roundDiv(law, n, d) * d| < d`\n\
         \x20   for all integers `n` and positive divisors `d`. -/\n\
         theorem directed_laws_satisfy_directed_ulp_bound (law : RoundingLaw) (n d : Int)\n\
         \x20   (hd : 0 < d) (hdir : isHalfRounding law = false) :\n\
         \x20   satisfiesDirectedUlpBound (n - roundDiv law n d * d) d := by\n\
         \x20 have hne : d ≠ 0 := by omega\n\
         \x20 have hdiv : d * Int.ediv n d + Int.emod n d = n := Int.ediv_add_emod n d\n\
         \x20 have hnn : 0 ≤ Int.emod n d := Int.emod_nonneg n hne\n\
         \x20 have hlt : Int.emod n d < d := Int.emod_lt_of_pos n hd\n\
         \x20 have hcomm : Int.ediv n d * d = d * Int.ediv n d := Int.mul_comm (Int.ediv n d) d\n\
         \x20 have hplus : (Int.ediv n d + 1) * d = d * Int.ediv n d + d := by\n\
         \x20   rw [Int.add_mul, Int.one_mul, hcomm]\n\
         \x20 unfold satisfiesDirectedUlpBound roundDiv\n\
         \x20 refine ⟨hd, ?_⟩\n\
         \x20 cases law <;> simp [isHalfRounding] at hdir ⊢\n\
         \x20 · split <;> omega\n\
         \x20 · omega\n\
         \x20 · split\n\
         \x20   · omega\n\
         \x20   · split <;> omega\n\
         \x20 · split\n\
         \x20   · split <;> omega\n\
         \x20   · omega\n\n\
         /-- Theorem (FA-INV-06): Exact multiples round without error under all nine laws. -/\n\
         theorem exact_multiple_is_exact (law : RoundingLaw) (q d : Int) (hd : 0 < d) :\n\
         \x20   roundDiv law (q * d) d = q := by\n\
         \x20 have hne : d ≠ 0 := by omega\n\
         \x20 have hq : Int.ediv (q * d) d = q := Int.mul_ediv_cancel q hne\n\
         \x20 have hr : Int.emod (q * d) d = 0 := Int.mul_emod_left q d\n\
         \x20 unfold roundDiv\n\
         \x20 rw [hq, hr]\n\
         \x20 cases law with\n\
         \x20 | HalfUp => dsimp only; split <;> omega\n\
         \x20 | HalfDown => dsimp only; split <;> omega\n\
         \x20 | HalfEven =>\n\
         \x20     dsimp only\n\
         \x20     split\n\
         \x20     · omega\n\
         \x20     · split\n\
         \x20       · rfl\n\
         \x20       · omega\n\
         \x20 | HalfAwayFromZero =>\n\
         \x20     dsimp only\n\
         \x20     split\n\
         \x20     · omega\n\
         \x20     · split\n\
         \x20       · rfl\n\
         \x20       · omega\n\
         \x20 | HalfTowardZero =>\n\
         \x20     dsimp only\n\
         \x20     split\n\
         \x20     · omega\n\
         \x20     · split\n\
         \x20       · rfl\n\
         \x20       · omega\n\
         \x20 | Ceiling => simp\n\
         \x20 | Floor => rfl\n\
         \x20 | TowardZero => dsimp only; split <;> simp\n\
         \x20 | AwayFromZero => dsimp only; split <;> simp\n\n\
         /-- Theorem (FA-INV-06): HalfEven breaks exact half-way ties to an even integer. -/\n\
         theorem half_even_tie_is_even (n d : Int) (htie : 2 * Int.emod n d = d) :\n\
         \x20   Int.emod (roundDiv .HalfEven n d) 2 = 0 := by\n\
         \x20 unfold roundDiv\n\
         \x20 dsimp only\n\
         \x20 split\n\
         \x20 · omega\n\
         \x20 · split\n\
         \x20   · omega\n\
         \x20   · split\n\
         \x20     · assumption\n\
         \x20     · rename_i hne_even\n\
         \x20       have hq_nn : 0 ≤ Int.emod (Int.ediv n d) 2 := Int.emod_nonneg (Int.ediv n d) (by omega)\n\
         \x20       have hq_lt : Int.emod (Int.ediv n d) 2 < 2 := Int.emod_lt_of_pos (Int.ediv n d) (by omega)\n\
         \x20       have hq_one : Int.emod (Int.ediv n d) 2 = 1 := by omega\n\
         \x20       have hq_div : 2 * Int.ediv (Int.ediv n d) 2 + Int.emod (Int.ediv n d) 2 = Int.ediv n d :=\n\
         \x20         Int.ediv_add_emod (Int.ediv n d) 2\n\
         \x20       have heq : Int.ediv n d + 1 = (Int.ediv (Int.ediv n d) 2 + 1) * 2 := by omega\n\
         \x20       rw [heq]\n\
         \x20       exact Int.mul_emod_left (Int.ediv (Int.ediv n d) 2 + 1) 2\n\n\
         end FrankenAccounting.RoundingLaws\n",
    );
    out
}

fn lower_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => first.to_lowercase().collect::<String>() + chars.as_str(),
    }
}

/// Generate `formal/lean/FrankenAccounting/Period.lean` from `registries/period_states.toml`.
fn generate_period_lean(period_states_toml: &str) -> (String, Vec<(String, String, bool)>) {
    let doc = fa_registry::toml::parse(period_states_toml).expect("period_states.toml parses");
    let states = doc
        .arrays
        .get("state")
        .expect("period_states.toml [[state]]");
    let transitions = doc
        .arrays
        .get("transition")
        .expect("period_states.toml [[transition]]");

    let mut out = String::new();
    out.push_str(
        "-- GENERATED FROM registries/period_states.toml BY fa-money formal_anchors generator (fa-8x9, fa-09q8).\n\
         -- DO NOT EDIT BY HAND; registries/period_states.toml is the single source of truth.\n\
         -- Invariant mapping: FA-INV-03 (period state machine & admissibility)\n\
         -- Evidence class: proof (Lean 4)\n\n\
         namespace FrankenAccounting.Period\n\n\
         inductive PeriodState : Type\n",
    );
    for st in states {
        let name = st.get("name").and_then(|v| v.as_str()).expect("state.name");
        out.push_str(&format!("  | {name}\n"));
    }
    out.push_str(
        "  deriving DecidableEq, Repr\n\n\
         /-- Lawful single-step transitions of `registries/period_states.toml`, parameterized by `requiresCase`. -/\n\
         inductive StepWithPolicy : Bool → PeriodState → PeriodState → Prop\n",
    );
    let mut edges = Vec::with_capacity(transitions.len());
    for tr in transitions {
        let action = tr
            .get("action")
            .and_then(|v| v.as_str())
            .expect("transition.action");
        let from = tr
            .get("from")
            .and_then(|v| v.as_str())
            .expect("transition.from");
        let to = tr
            .get("to")
            .and_then(|v| v.as_str())
            .expect("transition.to");
        let requires_case = tr
            .get("requires_case")
            .and_then(|v| v.as_bool())
            .expect("transition.requires_case");
        let ctor = format!("{}{from}To{to}", lower_first(action));
        out.push_str(&format!(
            "  | {ctor} : StepWithPolicy {requires_case} .{from} .{to}\n"
        ));
        edges.push((from.to_string(), to.to_string(), requires_case));
    }
    out.push_str(
        "\n/-- Any lawful single-step transition (whether case-bound or ordinary). -/\n\
         def Step (fromState toState : PeriodState) : Prop :=\n\
         \x20 ∃ requiresCase : Bool, StepWithPolicy requiresCase fromState toState\n\n\
         /-- Reflexive-transitive reachability using only non-case-bound transitions (`requiresCase = false`). -/\n\
         inductive ReachableWithoutCase : PeriodState → PeriodState → Prop\n\
         \x20 | refl (s : PeriodState) : ReachableWithoutCase s s\n\
         \x20 | step {a b c : PeriodState} :\n\
         \x20     StepWithPolicy false a b → ReachableWithoutCase b c → ReachableWithoutCase a c\n\n\
         private theorem locked_is_sink_aux {a b : PeriodState}\n\
         \x20   (h : ReachableWithoutCase a b) (ha : a = .Locked) : b = .Locked := by\n\
         \x20 induction h with\n\
         \x20 | refl _ => exact ha\n\
         \x20 | step hstep _ _ =>\n\
         \x20     subst ha\n\
         \x20     cases hstep\n\n\
         /-- Theorem (FA-INV-03): Once `Locked`, no sequence of non-case-bound transitions can leave `Locked`. -/\n\
         theorem locked_is_sink_without_case (s : PeriodState)\n\
         \x20   (h : ReachableWithoutCase .Locked s) : s = .Locked :=\n\
         \x20 locked_is_sink_aux h rfl\n\n\
         /-- Theorem (FA-INV-03): No path from `Locked` to `Open` exists without a case-bound `Reopen`. -/\n\
         theorem locked_cannot_reach_open_without_case :\n\
         \x20   ¬ ReachableWithoutCase .Locked .Open := by\n\
         \x20 intro h\n\
         \x20 have eq := locked_is_sink_without_case .Open h\n\
         \x20 cases eq\n\n\
         /-- Theorem (FA-INV-03): No path from `Locked` to `SoftClosed` exists without a case-bound `Reopen`. -/\n\
         theorem locked_cannot_reach_softClosed_without_case :\n\
         \x20   ¬ ReachableWithoutCase .Locked .SoftClosed := by\n\
         \x20 intro h\n\
         \x20 have eq := locked_is_sink_without_case .SoftClosed h\n\
         \x20 cases eq\n\n\
         /-- Theorem (FA-INV-03): `Future` is unreachable from any state (once opened, a period is never Future again). -/\n\
         theorem future_unreachable_from_non_future (s : PeriodState) :\n\
         \x20   ¬ Step s .Future := by\n\
         \x20 intro ⟨_, h⟩\n\
         \x20 cases h\n\n\
         /-- Theorem (FA-INV-03): `Future` cannot jump directly to `Locked` without passing through `Open` and `Closed`. -/\n\
         theorem no_direct_future_to_locked :\n\
         \x20   ¬ Step .Future .Locked := by\n\
         \x20 intro ⟨_, h⟩\n\
         \x20 cases h\n\n\
         /-- Theorem (FA-INV-03): `Open` cannot jump directly to `Locked` without first closing (`Closed`). -/\n\
         theorem no_direct_open_to_locked :\n\
         \x20   ¬ Step .Open .Locked := by\n\
         \x20 intro ⟨_, h⟩\n\
         \x20 cases h\n\n\
         end FrankenAccounting.Period\n",
    );
    (out, edges)
}

fn can_reach_without_case(edges: &[(String, String, bool)], start: &str, target: &str) -> bool {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(start.to_string());
    queue.push_back(start.to_string());
    while let Some(curr) = queue.pop_front() {
        if curr == target {
            return true;
        }
        for (from, to, requires_case) in edges {
            if !requires_case && from == &curr && visited.insert(to.clone()) {
                queue.push_back(to.clone());
            }
        }
    }
    false
}

#[test]
fn rounding_laws_toml_generates_lean_definitions_and_catches_planted_weakened_bound() {
    let generated = generate_rounding_laws_lean(2);
    assert_eq!(
        generated, ROUNDING_LAWS_LEAN,
        "formal/lean/FrankenAccounting/RoundingLaws.lean drifted from registries/rounding_laws.toml generator"
    );

    // Planted negative (fa-8x9 / fa-09q8 acceptance): weakening the half-ULP bound to 1 ULP fails the diff.
    let weakened = generate_rounding_laws_lean(1);
    assert_ne!(
        weakened, ROUNDING_LAWS_LEAN,
        "weakening the half-ULP bound to 1 ULP must fail the generated-definition diff"
    );
}

#[test]
fn planted_period_transition_breaks_reachability() {
    let (generated, edges) = generate_period_lean(PERIOD_STATES_TOML);
    assert_eq!(
        generated, PERIOD_LEAN,
        "formal/lean/FrankenAccounting/Period.lean drifted from registries/period_states.toml generator"
    );
    assert!(
        !can_reach_without_case(&edges, "Locked", "Open"),
        "registered period_states.toml must not allow Locked -> Open without requires_case = true"
    );
    assert!(
        !can_reach_without_case(&edges, "Locked", "SoftClosed"),
        "registered period_states.toml must not allow Locked -> SoftClosed without requires_case = true"
    );

    // Planted negative (fa-09q8 acceptance): flipping Locked -> Open to requires_case = false
    // breaks both the generated Lean file diff and the reachability invariant.
    let needle = "action = \"Reopen\"\nfrom = \"Locked\"\nto = \"Open\"\ncapability = \"reopen\"\napprovals = 2\nrequires_case = true";
    assert!(
        PERIOD_STATES_TOML.contains(needle),
        "period_states.toml missing expected Locked -> Open transition block"
    );
    let planted_toml = PERIOD_STATES_TOML.replacen(
        needle,
        "action = \"Reopen\"\nfrom = \"Locked\"\nto = \"Open\"\ncapability = \"reopen\"\napprovals = 2\nrequires_case = false",
        1,
    );
    let (planted_lean, planted_edges) = generate_period_lean(&planted_toml);
    assert_ne!(
        planted_lean, PERIOD_LEAN,
        "planting a non-case-bound Locked -> Open transition must fail the Period.lean generator diff"
    );
    assert!(
        can_reach_without_case(&planted_edges, "Locked", "Open"),
        "planted non-case-bound Locked -> Open transition must violate Locked->Open unreachability"
    );
}

#[test]
fn theorem_inventory_matches_proof_lanes() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let artifacts = EvidenceArtifacts::embedded().expect("evidence_artifacts.toml");
    artifacts
        .verify_store(repo_root)
        .expect("evidence_artifacts.toml store verification must pass");
    let lean_art = artifacts
        .get("FA-ART-LEAN-01")
        .expect("FA-ART-LEAN-01 must be registered");
    let ArtifactWitness::Lean(lean) = &lean_art.witness else {
        panic!("FA-ART-LEAN-01 must be a Lean witness");
    };
    assert!(
        lean.theorem_inventory.len() >= 38,
        "expected comprehensive Lean theorem inventory, found {}",
        lean.theorem_inventory.len()
    );
    for thm in &lean.theorem_inventory {
        assert_eq!(thm.sorry_count, 0, "theorem {} has sorry", thm.name);
        for ax in &thm.axioms_used {
            assert!(
                ax != "sorryAx" && ax != "Classical.choice",
                "theorem {} uses forbidden axiom {ax}",
                thm.name
            );
        }
    }

    let invariants = Invariants::embedded().expect("invariants.toml");
    let proof_lanes = ProofLanes::embedded(&invariants).expect("proof_lanes.toml");
    let lean_sources = [
        ("FrankenAccounting.Amount", AMOUNT_LEAN),
        ("FrankenAccounting.RoundingLaws", ROUNDING_LAWS_LEAN),
        ("FrankenAccounting.Allocation", ALLOCATION_LEAN),
        ("FrankenAccounting.Supersession", SUPERSESSION_LEAN),
        ("FrankenAccounting.Period", PERIOD_LEAN),
        ("FrankenAccounting.Bitemporal", BITEMPORAL_LEAN),
        ("FrankenAccounting.Escrow", ESCROW_LEAN),
    ];

    let live_lean_lanes: Vec<_> = proof_lanes
        .lanes
        .iter()
        .filter(|l| l.engine == "lean4")
        .collect();
    assert_eq!(live_lean_lanes.len(), 7, "expected all 7 Lean proof lanes");
    for lane in live_lean_lanes {
        assert_eq!(
            lane.status, "live",
            "Lean proof lane {} must be live",
            lane.id
        );
        assert_eq!(
            lane.artifact.as_deref(),
            Some("FA-ART-LEAN-01"),
            "Lean proof lane {} must cite FA-ART-LEAN-01",
            lane.id
        );
        assert!(
            !lane.theorems.is_empty(),
            "Lean proof lane {} must declare theorems",
            lane.id
        );
        for thm_name in &lane.theorems {
            let entry = lean
                .theorem_inventory
                .iter()
                .find(|t| &t.name == thm_name)
                .unwrap_or_else(|| {
                    panic!(
                        "lane {} theorem {thm_name} missing from FA-ART-LEAN-01",
                        lane.id
                    )
                });
            let short_name = thm_name.rsplit('.').next().expect("short theorem name");
            let (_, src) = lean_sources
                .iter()
                .find(|(m, _)| *m == entry.module)
                .unwrap_or_else(|| panic!("unknown Lean module {}", entry.module));
            assert!(
                src.contains(&format!("theorem {short_name}")),
                "Lean source {} missing theorem declaration `{short_name}`",
                entry.module
            );
        }
    }

    let inv06_proofs = invariants
        .clauses
        .iter()
        .find(|c| c.invariant == "FA-INV-06" && c.id == "proofs")
        .expect("FA-INV-06.proofs clause");
    assert!(
        matches!(inv06_proofs.status, Status::Live { .. }),
        "FA-INV-06.proofs must be live"
    );
    assert_eq!(
        inv06_proofs.artifact.as_deref(),
        Some("FA-ART-LEAN-01"),
        "FA-INV-06.proofs must cite FA-ART-LEAN-01"
    );
    assert!(
        !inv06_proofs.theorems.is_empty(),
        "FA-INV-06.proofs must list its Lean theorems"
    );
}

#[test]
fn lean_formal_anchors_have_zero_sorry_and_match_concrete_rust_vectors() {
    for (name, src) in [
        ("Amount.lean", AMOUNT_LEAN),
        ("RoundingLaws.lean", ROUNDING_LAWS_LEAN),
        ("Allocation.lean", ALLOCATION_LEAN),
        ("Supersession.lean", SUPERSESSION_LEAN),
        ("Period.lean", PERIOD_LEAN),
        ("Bitemporal.lean", BITEMPORAL_LEAN),
        ("Escrow.lean", ESCROW_LEAN),
    ] {
        assert!(
            !src.contains("sorry"),
            "Lean module {name} must not contain `sorry`"
        );
        assert!(
            !src.contains("admit "),
            "Lean module {name} must not contain `admit`"
        );
    }

    // 1. Concrete vector cross-checks for Amount group laws
    let u = UnitId(1);
    for (a, b, c) in [
        (0i128, 0i128, 0i128),
        (12_500, -4_500, 8_000),
        (-999_999, 123_456, 777_777),
    ] {
        let amt_a = Amount::new(u, a);
        let amt_b = Amount::new(u, b);
        let amt_c = Amount::new(u, c);
        let zero = Amount::zero(u);

        assert_eq!(
            amt_a
                .checked_add(amt_b)
                .unwrap()
                .checked_add(amt_c)
                .unwrap(),
            amt_a
                .checked_add(amt_b.checked_add(amt_c).unwrap())
                .unwrap()
        );
        assert_eq!(amt_a.checked_add(amt_b), amt_b.checked_add(amt_a));
        assert_eq!(amt_a.checked_add(zero).unwrap(), amt_a);
        assert_eq!(
            amt_a.checked_add(amt_a.checked_neg().unwrap()).unwrap(),
            zero
        );
    }

    // 2. Concrete vector cross-checks for all 9 RoundingLaws & half-ULP / directed-ULP bounds
    for law in RoundingLaw::ALL {
        let is_half = matches!(
            law,
            RoundingLaw::HalfUp
                | RoundingLaw::HalfDown
                | RoundingLaw::HalfEven
                | RoundingLaw::HalfAwayFromZero
                | RoundingLaw::HalfTowardZero
        );
        for d in [2u128, 3, 7, 10, 100] {
            for r in 0..d {
                for neg in [false, true] {
                    let q = 42u128;
                    let rounded_q = law.apply_magnitude(q, r, d, neg).unwrap();
                    let err_num = if rounded_q == q { r } else { d - r };
                    if is_half {
                        assert!(
                            2 * err_num <= d,
                            "law {:?} violated half-ULP bound: r={r}, d={d}, err={err_num}",
                            law
                        );
                    } else {
                        assert!(
                            err_num < d,
                            "law {:?} violated 1-ULP bound: r={r}, d={d}, err={err_num}",
                            law
                        );
                    }
                }
            }
        }
    }

    // 3. Concrete vector cross-checks for largest_remainder allocation conservation
    for total in [-1000i128, -101, 0, 100, 101, 999_999] {
        let shares = largest_remainder(Amount::new(u, total), &[3, 3, 4]).unwrap();
        let sum: i128 = shares.iter().map(|s| s.mantissa).sum();
        assert_eq!(sum, total);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct TwoPhaseState {
    tick: u8,
    // Sorted pairs (hold_id, disposition_tag: 1=Posts, 2=Voids, 3=Expires)
    resolutions: Vec<(u8, u8)>,
}

fn explore_two_phase_model(enforce_identity_guard_on_sweep: bool) -> Result<usize, String> {
    let init = TwoPhaseState {
        tick: 0,
        resolutions: Vec::new(),
    };
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(init.clone());
    queue.push_back(init);

    while let Some(state) = queue.pop_front() {
        // Check Invariant: SingleResolutionPerHold (FA-INV-09)
        for hold in [1u8, 2u8] {
            let count = state.resolutions.iter().filter(|(h, _)| *h == hold).count();
            if count > 1 {
                return Err(format!(
                    "SingleResolutionPerHold violated for hold {hold}: resolutions={:?}",
                    state.resolutions
                ));
            }
        }
        // Check Invariant: ExpiryRespectsTimeEvidence
        if state
            .resolutions
            .iter()
            .any(|(_, disp)| *disp == 3 && state.tick < 2)
        {
            return Err("ExpiryRespectsTimeEvidence violated".into());
        }

        // Next actions:
        // 1. AdvanceTimeTick
        if state.tick < 3 {
            let mut next = state.clone();
            next.tick += 1;
            if visited.insert(next.clone()) {
                queue.push_back(next);
            }
        }
        // 2. CallerResolve(h, Posts|Voids)
        for hold in [1u8, 2u8] {
            let already_resolved = state.resolutions.iter().any(|(h, _)| *h == hold);
            if !already_resolved {
                for disp in [1u8, 2u8] {
                    let mut next = state.clone();
                    next.resolutions.push((hold, disp));
                    next.resolutions.sort_unstable();
                    next.resolutions.dedup();
                    if visited.insert(next.clone()) {
                        queue.push_back(next);
                    }
                }
            }
        }
        // 3. SweepExpire(h)
        if state.tick >= 2 {
            for hold in [1u8, 2u8] {
                let already_resolved = state.resolutions.iter().any(|(h, _)| *h == hold);
                if !enforce_identity_guard_on_sweep || !already_resolved {
                    let mut next = state.clone();
                    next.resolutions.push((hold, 3));
                    next.resolutions.sort_unstable();
                    next.resolutions.dedup();
                    if visited.insert(next.clone()) {
                        queue.push_back(next);
                    }
                }
            }
        }
    }
    Ok(visited.len())
}

#[test]
fn tla_specs_declare_a_spec_and_the_rust_two_phase_model_catches_a_missing_identity_guard() {
    for (name, spec) in [
        ("CloseDagUnderCrashes.tla", CLOSE_DAG_TLA),
        ("TwoPhaseWithExpiry.tla", TWO_PHASE_TLA),
        ("TwoPhaseMissingIdentityGuard.tla", TWO_PHASE_BUGGY_TLA),
        ("DraftPromotionMovingTrunk.tla", DRAFT_PROMOTION_TLA),
        ("RestatementLifecycle.tla", RESTATEMENT_TLA),
        ("MergeTrain.tla", MERGE_TRAIN_TLA),
    ] {
        assert!(
            spec.contains("SPECIFICATION") || spec.contains("Spec =="),
            "{name} missing Spec definition"
        );
    }

    // Positive: TwoPhaseWithExpiry satisfies SingleResolutionPerHold across all reachable states
    let states_explored =
        explore_two_phase_model(true).expect("TwoPhaseWithExpiry must satisfy all invariants");
    assert!(
        states_explored >= 36,
        "expected full state space exploration"
    );

    // Planted negative (fa-8x9 acceptance): TwoPhaseMissingIdentityGuard violates SingleResolutionPerHold
    let counterexample = explore_two_phase_model(false)
        .expect_err("removing identity-uniqueness guard must report double-release counterexample");
    assert!(counterexample.contains("SingleResolutionPerHold violated"));
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 72) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let j = i * 4;
            *word = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        for byte in word.to_be_bytes() {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
    }
    hex
}

#[test]
fn tlc_model_artifacts_match_proof_lanes() {
    // Self-check FIPS 180-4 SHA-256 against the standard "abc" vector before trusting digests.
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let artifacts = EvidenceArtifacts::embedded().expect("evidence_artifacts.toml");
    artifacts
        .verify_store(repo_root)
        .expect("evidence_artifacts.toml store verification must pass");

    let invariants = Invariants::embedded().expect("invariants.toml");
    let proof_lanes = ProofLanes::embedded(&invariants).expect("proof_lanes.toml");

    let tlc_lanes: Vec<_> = proof_lanes
        .lanes
        .iter()
        .filter(|l| l.engine == "tlaplus")
        .collect();
    assert_eq!(tlc_lanes.len(), 4, "expected all 4 TLA+ model lanes");

    let expected_bindings = [
        (
            "FA-MODEL-01",
            "FA-ART-TLC-01",
            "formal/tla/CloseDagUnderCrashes.tla",
            "formal/tla/CloseDagUnderCrashes.cfg",
        ),
        (
            "FA-MODEL-02",
            "FA-ART-TLC-02",
            "formal/tla/TwoPhaseWithExpiry.tla",
            "formal/tla/TwoPhaseWithExpiry.cfg",
        ),
        (
            "FA-MODEL-03",
            "FA-ART-TLC-03",
            "formal/tla/DraftPromotionMovingTrunk.tla",
            "formal/tla/DraftPromotionMovingTrunk.cfg",
        ),
        (
            "FA-MODEL-04",
            "FA-ART-TLC-04",
            "formal/tla/RestatementLifecycle.tla",
            "formal/tla/RestatementLifecycle.cfg",
        ),
    ];

    for (lane_id, expected_art_id, expected_spec_rel, expected_cfg_rel) in expected_bindings {
        let lane = tlc_lanes
            .iter()
            .find(|l| l.id == lane_id)
            .unwrap_or_else(|| panic!("missing TLA+ proof lane {lane_id}"));
        assert_eq!(lane.status, "live", "TLA+ lane {lane_id} must be live");
        assert_eq!(
            lane.artifact.as_deref(),
            Some(expected_art_id),
            "TLA+ lane {lane_id} must cite {expected_art_id}"
        );
        assert_eq!(
            lane.artifact_path, expected_spec_rel,
            "TLA+ lane {lane_id} artifact_path mismatch"
        );

        let art = artifacts
            .get(expected_art_id)
            .unwrap_or_else(|| panic!("missing evidence artifact {expected_art_id}"));
        let ArtifactWitness::Tlc(tlc) = &art.witness else {
            panic!("{expected_art_id} must be a TLC witness");
        };
        assert_eq!(tlc.result, "pass", "{expected_art_id} result must be pass");
        assert!(
            tlc.distinct_states >= 1
                && tlc.states_generated >= tlc.distinct_states
                && tlc.depth >= 1,
            "{expected_art_id} has invalid TLC exploration counts: {tlc:?}"
        );
        assert!(
            tlc.tlc_version.contains("TLC"),
            "{expected_art_id} tlc_version must identify TLC: {}",
            tlc.tlc_version
        );

        let spec_bytes = std::fs::read(repo_root.join(expected_spec_rel))
            .unwrap_or_else(|e| panic!("cannot read {expected_spec_rel}: {e}"));
        let cfg_bytes = std::fs::read(repo_root.join(expected_cfg_rel))
            .unwrap_or_else(|e| panic!("cannot read {expected_cfg_rel}: {e}"));
        let spec_text = std::str::from_utf8(&spec_bytes).expect("UTF-8 TLA+ spec");
        assert!(
            spec_text.contains("Stated bounds:"),
            "{expected_spec_rel} must explicitly state its model bounds (§16.7)"
        );

        let live_spec_sha = sha256_hex(&spec_bytes);
        let live_cfg_sha = sha256_hex(&cfg_bytes);
        assert_eq!(
            tlc.spec_sha256, live_spec_sha,
            "{expected_art_id} spec_sha256 drifted from {expected_spec_rel}"
        );
        assert_eq!(
            tlc.cfg_sha256, live_cfg_sha,
            "{expected_art_id} cfg_sha256 drifted from {expected_cfg_rel}"
        );

        // Planted negative: modifying a single byte of the spec or cfg must break the pinned digest.
        let mut tampered_spec = spec_bytes.clone();
        tampered_spec.push(b'\n');
        assert_ne!(
            sha256_hex(&tampered_spec),
            tlc.spec_sha256,
            "tampered {expected_spec_rel} must diverge from pinned spec_sha256"
        );
        let mut tampered_cfg = cfg_bytes.clone();
        tampered_cfg.push(b'\n');
        assert_ne!(
            sha256_hex(&tampered_cfg),
            tlc.cfg_sha256,
            "tampered {expected_cfg_rel} must diverge from pinned cfg_sha256"
        );
    }

    // Planted negative: a TLC witness with zero distinct states is refused by the ledger parser.
    let raw_registry =
        std::fs::read_to_string(repo_root.join("registries/evidence_artifacts.toml"))
            .expect("read evidence_artifacts.toml");
    let tampered_registry = raw_registry.replacen("distinct_states = 42", "distinct_states = 0", 1);
    let err = EvidenceArtifacts::from_text(&tampered_registry)
        .expect_err("TLC witness with distinct_states = 0 must be refused");
    assert!(err.to_string().contains("distinct_states"), "{err}");
}

const CLOSE_DAG_TLA: &str = include_str!("../../../formal/tla/CloseDagUnderCrashes.tla");
const TWO_PHASE_TLA: &str = include_str!("../../../formal/tla/TwoPhaseWithExpiry.tla");
const TWO_PHASE_BUGGY_TLA: &str =
    include_str!("../../../formal/tla/TwoPhaseMissingIdentityGuard.tla");
const DRAFT_PROMOTION_TLA: &str = include_str!("../../../formal/tla/DraftPromotionMovingTrunk.tla");
const RESTATEMENT_TLA: &str = include_str!("../../../formal/tla/RestatementLifecycle.tla");
const MERGE_TRAIN_TLA: &str = include_str!("../../../formal/tla/MergeTrain.tla");
