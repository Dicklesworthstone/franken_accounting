/-
  FrankenAccounting Formal Anchor — Allocation Conservation & Per-Share Bounds
  (plan §6.3, §16.7, fa-8x9, fa-09q8)
  Invariant mapping: FA-INV-06 (allocation conservation and residual bounds)
  Evidence class: proof (Lean 4)
  No-claim boundary: proves exact conservation and per-share unit bounds for list-based
  largest-remainder allocation over Nat weights; does not claim verification of the compiled Rust binary.
-/

namespace FrankenAccounting.Allocation

/-- Two-part allocation assigning `s1` and the exact remainder `total - s1` conserves `total`. -/
def allocateTwo (total s1 : Int) : Int × Int :=
  (s1, total - s1)

theorem allocateTwo_conserves_total (total s1 : Int) :
    let (a, b) := allocateTwo total s1
    a + b = total := by
  simp [allocateTwo]
  omega

/-- Adding the exact integer remainder `total - baseSum` to the designated residual share
    conserves `total` for any number of base shares summing to `baseSum`. -/
theorem largestRemainder_conserves_total (total baseSum : Int) :
    let residual := total - baseSum
    baseSum + residual = total := by
  intro residual
  omega

/-- Each floor share `q_i = (total * w_i) / W` has a non-negative remainder strictly bounded by `W`. -/
theorem floorShare_residual_bounded (num weightSum : Nat) (hPos : 0 < weightSum) :
    num % weightSum < weightSum := by
  exact Nat.mod_lt num hPos

/-- Sum of a list of natural numbers. -/
def natSum : List Nat → Nat
  | [] => 0
  | x :: xs => x + natSum xs

/-- Count of `true` flags in a boolean mask. -/
def countTrue : List Bool → Nat
  | [] => 0
  | true :: bs => 1 + countTrue bs
  | false :: bs => countTrue bs

/-- Floor shares `(total * w_i) / W` across a list of weights. -/
def floorShares (total W : Nat) (weights : List Nat) : List Nat :=
  weights.map (fun w => (total * w) / W)

private theorem floorShares_nil (total W : Nat) : floorShares total W [] = [] := rfl

private theorem floorShares_cons (total W w : Nat) (ws : List Nat) :
    floorShares total W (w :: ws) = (total * w) / W :: floorShares total W ws := rfl

private theorem nat_le_of_mul_le_mul_right {a b c : Nat} (h : a * c ≤ b * c) (hc : 0 < c) :
    a ≤ b := by
  match Nat.decLe a b with
  | isTrue hle => exact hle
  | isFalse hnot =>
      have hgt : b + 1 ≤ a := by omega
      have hmul : (b + 1) * c ≤ a * c := Nat.mul_le_mul_right c hgt
      rw [Nat.add_mul, Nat.one_mul] at hmul
      omega

private theorem nat_lt_of_mul_lt_mul_right {a b c : Nat} (h : a * c < b * c) :
    a < b := by
  match Nat.decLt a b with
  | isTrue hlt => exact hlt
  | isFalse hnot =>
      have hge : b ≤ a := by omega
      have hmul : b * c ≤ a * c := Nat.mul_le_mul_right c hge
      omega

/-- Apply a boolean remainder-bump mask (adding 1 to selected indices, 0 to others). -/
def applyBumps : List Nat → List Bool → List Nat
  | [], _ => []
  | xs, [] => xs
  | x :: xs, true :: bs => (x + 1) :: applyBumps xs bs
  | x :: xs, false :: bs => x :: applyBumps xs bs

/-- Bump the first `k` elements by 1 (canonical remainder distribution after sorting). -/
def bumpFirst : Nat → List Nat → List Nat
  | 0, xs => xs
  | _, [] => []
  | k + 1, x :: xs => (x + 1) :: bumpFirst k xs

theorem natSum_floorShares_mul_le (total W : Nat) (weights : List Nat) :
    natSum (floorShares total W weights) * W ≤ total * natSum weights := by
  induction weights with
  | nil =>
      rw [floorShares_nil]
      simp [natSum]
  | cons w ws ih =>
      rw [floorShares_cons]
      simp only [natSum]
      rw [Nat.add_mul, Nat.mul_add]
      have hhead : (total * w) / W * W ≤ total * w := Nat.div_mul_le_self (total * w) W
      exact Nat.add_le_add hhead ih

/-- Theorem (FA-INV-06): The sum of floor shares never exceeds `total`. -/
theorem floorShares_sum_le_total (total : Nat) (weights : List Nat)
    (hW : 0 < natSum weights) :
    natSum (floorShares total (natSum weights) weights) ≤ total := by
  have hmul := natSum_floorShares_mul_le total (natSum weights) weights
  exact nat_le_of_mul_le_mul_right hmul hW

theorem total_mul_lt_floorShares_plus_len_mul (total W : Nat) (hW : 0 < W)
    (weights : List Nat) (hne : weights ≠ []) :
    total * natSum weights < (natSum (floorShares total W weights) + weights.length) * W := by
  induction weights with
  | nil => contradiction
  | cons w ws ih =>
      rw [floorShares_cons]
      simp only [natSum, List.length_cons]
      have hhead : total * w < ((total * w) / W + 1) * W := by
        have hdm := Nat.div_add_mod (total * w) W
        have hmod := Nat.mod_lt (total * w) hW
        rw [Nat.add_mul, Nat.one_mul, Nat.mul_comm ((total * w) / W) W]
        omega
      cases ws with
      | nil =>
          rw [floorShares_nil]
          simp only [natSum, List.length_nil, Nat.add_zero, Nat.mul_zero]
          exact hhead
      | cons w2 ws2 =>
          have ih' := ih (by simp)
          have hlhs : total * (w + natSum (w2 :: ws2)) = total * w + total * natSum (w2 :: ws2) :=
            Nat.mul_add total w (natSum (w2 :: ws2))
          have hrhs :
              ((total * w) / W + natSum (floorShares total W (w2 :: ws2)) +
                ((w2 :: ws2).length + 1)) * W =
              ((total * w) / W + 1) * W +
                (natSum (floorShares total W (w2 :: ws2)) + (w2 :: ws2).length) * W := by
            rw [← Nat.add_mul]
            congr 1
            omega
          rw [hlhs, hrhs]
          exact Nat.add_lt_add hhead ih'

/-- Theorem (FA-INV-06): The undistributed remainder `total - sum(floors)` is strictly less than
    the number of targets, so largest-remainder never adds more than 1 unit to any target. -/
theorem remainder_lt_length (total : Nat) (weights : List Nat)
    (hW : 0 < natSum weights) :
    total - natSum (floorShares total (natSum weights) weights) < weights.length := by
  have hne : weights ≠ [] := by
    intro h
    rw [h] at hW
    simp [natSum] at hW
  have hlen_pos : 0 < weights.length := by
    cases weights with
    | nil => contradiction
    | cons _ _ => simp
  have hlt := total_mul_lt_floorShares_plus_len_mul total (natSum weights) hW weights hne
  have htot : total < natSum (floorShares total (natSum weights) weights) + weights.length :=
    nat_lt_of_mul_lt_mul_right hlt
  omega

theorem natSum_applyBumps (xs : List Nat) (bs : List Bool) (hlen : xs.length = bs.length) :
    natSum (applyBumps xs bs) = natSum xs + countTrue bs := by
  induction xs generalizing bs with
  | nil =>
      cases bs with
      | nil => rfl
      | cons _ _ => cases hlen
  | cons x xs ih =>
      cases bs with
      | nil => cases hlen
      | cons b bs =>
          have htail : xs.length = bs.length := Nat.succ.inj hlen
          cases b with
          | true =>
              simp only [applyBumps, natSum, countTrue, ih bs htail]
              rw [Nat.add_assoc, Nat.add_left_comm 1, ← Nat.add_assoc]
          | false =>
              simp only [applyBumps, natSum, countTrue, ih bs htail, Nat.add_assoc]

/-- Theorem (FA-INV-06): Largest-remainder allocation over any positive-weight `List Nat`
    conserves `total` exactly when `total - sum(floors)` targets receive `+1`. -/
theorem largestRemainder_list_conserves_total (total : Nat) (weights : List Nat)
    (bs : List Bool) (hW : 0 < natSum weights)
    (hlen : bs.length = weights.length)
    (hcount : countTrue bs = total - natSum (floorShares total (natSum weights) weights)) :
    natSum (applyBumps (floorShares total (natSum weights) weights) bs) = total := by
  have hflen : (floorShares total (natSum weights) weights).length = bs.length := by
    rw [floorShares, List.length_map, hlen]
  rw [natSum_applyBumps _ bs hflen, hcount]
  have hle := floorShares_sum_le_total total weights hW
  exact Nat.add_sub_of_le hle

theorem natSum_bumpFirst (k : Nat) (xs : List Nat) (hk : k ≤ xs.length) :
    natSum (bumpFirst k xs) = natSum xs + k := by
  induction k generalizing xs with
  | zero => simp [bumpFirst]
  | succ k ih =>
      cases xs with
      | nil => simp at hk
      | cons x xs =>
          simp only [List.length_cons, Nat.succ_le_succ_iff] at hk
          simp [bumpFirst, natSum, ih xs hk]
          omega

/-- Theorem (FA-INV-06): Concrete `bumpFirst` distribution of the exact remainder over floor shares
    conserves `total`. -/
theorem bumpFirst_conserves_total (total : Nat) (weights : List Nat)
    (hW : 0 < natSum weights) :
    let floors := floorShares total (natSum weights) weights
    let rem := total - natSum floors
    natSum (bumpFirst rem floors) = total := by
  dsimp only
  have hlt := remainder_lt_length total weights hW
  have hle_sum := floorShares_sum_le_total total weights hW
  have hlen : (floorShares total (natSum weights) weights).length = weights.length := by
    simp [floorShares]
  have hrem_le :
      total - natSum (floorShares total (natSum weights) weights) ≤
        (floorShares total (natSum weights) weights).length := by
    rw [hlen]
    omega
  rw [natSum_bumpFirst _ _ hrem_le]
  omega

/-- Theorem (FA-INV-06): Every share `s_i` with bump `b ∈ {0, 1}` lies within 1 unit
    of the exact rational target `(total * w_i) / W` (`|s_i * W - total * w_i| ≤ W`, and
    strictly `< W` whenever an exact-multiple target is not bumped). -/
theorem share_within_one_unit_of_exact (total w W : Nat) (b : Bool) (hW : 0 < W) :
    let q := (total * w) / W
    let s := if b then q + 1 else q
    s * W ≤ total * w + W ∧ total * w < (s + 1) * W ∧
      (if s * W ≥ total * w then s * W - total * w ≤ W else total * w - s * W < W) := by
  have hdm : W * ((total * w) / W) + (total * w) % W = total * w := Nat.div_add_mod (total * w) W
  have hmod : (total * w) % W < W := Nat.mod_lt (total * w) hW
  have hqW : ((total * w) / W) * W = W * ((total * w) / W) := Nat.mul_comm _ W
  have hq1 : ((total * w) / W + 1) * W = W * ((total * w) / W) + W := by
    rw [Nat.add_mul, Nat.one_mul, hqW]
  have hq2 : ((total * w) / W + 1 + 1) * W = W * ((total * w) / W) + W + W := by
    rw [Nat.add_mul, Nat.one_mul, hq1]
  cases b
  · simp only [Bool.false_eq_true, ↓reduceIte]
    refine ⟨by omega, by omega, ?_⟩
    split <;> omega
  · simp only [↓reduceIte]
    refine ⟨by omega, by omega, ?_⟩
    split <;> omega

/-- Theorem (FA-INV-06): When a bumped target has a positive remainder `(total * w) % W > 0`
    (as in largest-remainder), its distance from exact `(total * w) / W` is strictly `< 1` unit. -/
theorem bumped_nonzero_remainder_strictly_within_one_unit (total w W : Nat)
    (hW : 0 < W) (hrem : 0 < (total * w) % W) :
    let s := (total * w) / W + 1
    total * w < s * W ∧ s * W - total * w < W := by
  have hdm : W * ((total * w) / W) + (total * w) % W = total * w := Nat.div_add_mod (total * w) W
  have hmod : (total * w) % W < W := Nat.mod_lt (total * w) hW
  have hqW : ((total * w) / W) * W = W * ((total * w) / W) := Nat.mul_comm _ W
  have hq1 : ((total * w) / W + 1) * W = W * ((total * w) / W) + W := by
    rw [Nat.add_mul, Nat.one_mul, hqW]
  dsimp only
  exact ⟨by omega, by omega⟩

end FrankenAccounting.Allocation
