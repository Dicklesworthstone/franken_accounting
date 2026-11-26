-- GENERATED FROM registries/rounding_laws.toml BY fa-money formal_anchors generator (fa-8x9, fa-09q8).
-- DO NOT EDIT BY HAND; registries/rounding_laws.toml is the single source of truth.
-- Invariant mapping: FA-INV-06 (rounding and residual bounds)
-- Evidence class: proof (Lean 4)

namespace FrankenAccounting.RoundingLaws

inductive RoundingLaw : Type
  | HalfUp -- id = 1: Round half toward positive infinity.
  | HalfDown -- id = 2: Round half toward negative infinity.
  | HalfEven -- id = 3: Banker's rounding: ties to the even neighbour (sign-symmetric).
  | HalfAwayFromZero -- id = 4: Ties away from zero (commercial rounding).
  | HalfTowardZero -- id = 5: Ties toward zero.
  | Ceiling -- id = 6: Toward positive infinity.
  | Floor -- id = 7: Toward negative infinity.
  | TowardZero -- id = 8: Truncate toward zero.
  | AwayFromZero -- id = 9: Away from zero.
  deriving DecidableEq, Repr

def lawId : RoundingLaw → Nat
  | .HalfUp => 1
  | .HalfDown => 2
  | .HalfEven => 3
  | .HalfAwayFromZero => 4
  | .HalfTowardZero => 5
  | .Ceiling => 6
  | .Floor => 7
  | .TowardZero => 8
  | .AwayFromZero => 9

def isHalfRounding : RoundingLaw → Bool
  | .HalfUp => true
  | .HalfDown => true
  | .HalfEven => true
  | .HalfAwayFromZero => true
  | .HalfTowardZero => true
  | .Ceiling => false
  | .Floor => false
  | .TowardZero => false
  | .AwayFromZero => false

/-- Half-ULP error bound predicate for nearest-neighbour laws (id 1..5): 2 * |r| ≤ d. -/
def satisfiesHalfUlpBound (residual divisor : Int) : Prop :=
  0 < divisor ∧ 2 * Int.natAbs residual ≤ Int.natAbs divisor

/-- Directed-ULP error bound predicate for directed laws (id 6..9): |r| < d. -/
def satisfiesDirectedUlpBound (residual divisor : Int) : Prop :=
  0 < divisor ∧ Int.natAbs residual < Int.natAbs divisor

/-- Exact division decomposition conservation: q * d + r = n. -/
theorem decomposition_conserves_numerator (n d q : Int) :
    let r := n - q * d
    q * d + r = n := by
  intro r
  omega

/-- Executable integer division rounding for all nine registered laws over `d > 0`,
    defined via Euclidean quotient `q = Int.ediv n d` and remainder `r = Int.emod n d`
    (`d * q + r = n`, `0 ≤ r < d`). -/
def roundDiv (law : RoundingLaw) (n d : Int) : Int :=
  let q := Int.ediv n d
  let r := Int.emod n d
  match law with
  | .HalfUp =>
      if 2 * r ≥ d then q + 1 else q
  | .HalfDown =>
      if 2 * r > d then q + 1 else q
  | .HalfEven =>
      if 2 * r > d then q + 1
      else if 2 * r < d then q
      else if Int.emod q 2 = 0 then q else q + 1
  | .HalfAwayFromZero =>
      if 2 * r > d then q + 1
      else if 2 * r < d then q
      else if n ≥ 0 then q + 1 else q
  | .HalfTowardZero =>
      if 2 * r > d then q + 1
      else if 2 * r < d then q
      else if n ≥ 0 then q else q + 1
  | .Ceiling =>
      if r = 0 then q else q + 1
  | .Floor =>
      q
  | .TowardZero =>
      if n ≥ 0 then q else if r = 0 then q else q + 1
  | .AwayFromZero =>
      if n ≥ 0 then (if r = 0 then q else q + 1) else q

/-- Theorem (FA-INV-06): Every half-family law satisfies `2 * |n - roundDiv(law, n, d) * d| ≤ d`
    for all integers `n` and positive divisors `d`. -/
theorem half_laws_satisfy_half_ulp_bound (law : RoundingLaw) (n d : Int)
    (hd : 0 < d) (hh : isHalfRounding law = true) :
    satisfiesHalfUlpBound (n - roundDiv law n d * d) d := by
  have hne : d ≠ 0 := by omega
  have hdiv : d * Int.ediv n d + Int.emod n d = n := Int.ediv_add_emod n d
  have hnn : 0 ≤ Int.emod n d := Int.emod_nonneg n hne
  have hlt : Int.emod n d < d := Int.emod_lt_of_pos n hd
  have hcomm : Int.ediv n d * d = d * Int.ediv n d := Int.mul_comm (Int.ediv n d) d
  have hplus : (Int.ediv n d + 1) * d = d * Int.ediv n d + d := by
    rw [Int.add_mul, Int.one_mul, hcomm]
  unfold satisfiesHalfUlpBound roundDiv
  refine ⟨hd, ?_⟩
  cases law <;> simp [isHalfRounding] at hh ⊢
  · split <;> omega
  · split <;> omega
  · split
    · omega
    · split
      · omega
      · split <;> omega
  · split
    · omega
    · split
      · omega
      · split <;> omega
  · split
    · omega
    · split
      · omega
      · split <;> omega

/-- Theorem (FA-INV-06): Every directed law satisfies `|n - roundDiv(law, n, d) * d| < d`
    for all integers `n` and positive divisors `d`. -/
theorem directed_laws_satisfy_directed_ulp_bound (law : RoundingLaw) (n d : Int)
    (hd : 0 < d) (hdir : isHalfRounding law = false) :
    satisfiesDirectedUlpBound (n - roundDiv law n d * d) d := by
  have hne : d ≠ 0 := by omega
  have hdiv : d * Int.ediv n d + Int.emod n d = n := Int.ediv_add_emod n d
  have hnn : 0 ≤ Int.emod n d := Int.emod_nonneg n hne
  have hlt : Int.emod n d < d := Int.emod_lt_of_pos n hd
  have hcomm : Int.ediv n d * d = d * Int.ediv n d := Int.mul_comm (Int.ediv n d) d
  have hplus : (Int.ediv n d + 1) * d = d * Int.ediv n d + d := by
    rw [Int.add_mul, Int.one_mul, hcomm]
  unfold satisfiesDirectedUlpBound roundDiv
  refine ⟨hd, ?_⟩
  cases law <;> simp [isHalfRounding] at hdir ⊢
  · split <;> omega
  · omega
  · split
    · omega
    · split <;> omega
  · split
    · split <;> omega
    · omega

/-- Theorem (FA-INV-06): Exact multiples round without error under all nine laws. -/
theorem exact_multiple_is_exact (law : RoundingLaw) (q d : Int) (hd : 0 < d) :
    roundDiv law (q * d) d = q := by
  have hne : d ≠ 0 := by omega
  have hq : Int.ediv (q * d) d = q := Int.mul_ediv_cancel q hne
  have hr : Int.emod (q * d) d = 0 := Int.mul_emod_left q d
  unfold roundDiv
  rw [hq, hr]
  cases law with
  | HalfUp => dsimp only; split <;> omega
  | HalfDown => dsimp only; split <;> omega
  | HalfEven =>
      dsimp only
      split
      · omega
      · split
        · rfl
        · omega
  | HalfAwayFromZero =>
      dsimp only
      split
      · omega
      · split
        · rfl
        · omega
  | HalfTowardZero =>
      dsimp only
      split
      · omega
      · split
        · rfl
        · omega
  | Ceiling => simp
  | Floor => rfl
  | TowardZero => dsimp only; split <;> simp
  | AwayFromZero => dsimp only; split <;> simp

/-- Theorem (FA-INV-06): HalfEven breaks exact half-way ties to an even integer. -/
theorem half_even_tie_is_even (n d : Int) (htie : 2 * Int.emod n d = d) :
    Int.emod (roundDiv .HalfEven n d) 2 = 0 := by
  unfold roundDiv
  dsimp only
  split
  · omega
  · split
    · omega
    · split
      · assumption
      · rename_i hne_even
        have hq_nn : 0 ≤ Int.emod (Int.ediv n d) 2 := Int.emod_nonneg (Int.ediv n d) (by omega)
        have hq_lt : Int.emod (Int.ediv n d) 2 < 2 := Int.emod_lt_of_pos (Int.ediv n d) (by omega)
        have hq_one : Int.emod (Int.ediv n d) 2 = 1 := by omega
        have hq_div : 2 * Int.ediv (Int.ediv n d) 2 + Int.emod (Int.ediv n d) 2 = Int.ediv n d :=
          Int.ediv_add_emod (Int.ediv n d) 2
        have heq : Int.ediv n d + 1 = (Int.ediv (Int.ediv n d) 2 + 1) * 2 := by omega
        rw [heq]
        exact Int.mul_emod_left (Int.ediv (Int.ediv n d) 2 + 1) 2

end FrankenAccounting.RoundingLaws
