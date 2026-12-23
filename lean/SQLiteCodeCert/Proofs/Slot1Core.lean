/-
  SQLiteCodeCert.Proofs.Slot1Core — Soundness & MemLayout Proofs for Slot 1 (`H01`–`H04`)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound, <= {propext}).
  Directly consumes `ConstellationCore.MemLayout` (`alignPad`, `alignPad_of_mod_zero`,
  `alignPadFits`, `alignPadFits_sound`, `mulFitsBound_sound`, `spansDisjoint`,
  `adjacent_aligned_spans_disjoint`) and `ConstellationCore.ByteSec` (`sliceInBounds_*`).
-/
import Vendor.ConstellationCoreSingle
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.Spec.Slot1Core

namespace SQLiteCodeCert.Proofs.Slot1Core

open ConstellationCore.ByteSec
open ConstellationCore.CertComb
open ConstellationCore.MemLayout
open SQLiteCodeCert.Spec
open SQLiteCodeCert.Spec.Slot1Core

private theorem le_div_of_mul_le {a b c : Nat} (hb : 0 < b) (h : a * b ≤ c) : a ≤ c / b := by
  have h1 := Nat.div_le_div_right (c := b) h
  rw [Nat.mul_div_cancel a hb] at h1
  exact h1

private theorem mul_le_of_div_pos {s : Nat} (hs1 : 1 ≤ s) (hsmax : s ≤ lookasideMaxSlot) :
    1 ≤ lookasideMaxTotal / s := by
  have hle : 1 * s ≤ lookasideMaxTotal := by
    rw [Nat.one_mul]
    exact Nat.le_trans hsmax (by decide : lookasideMaxSlot ≤ lookasideMaxTotal)
  exact le_div_of_mul_le hs1 hle

/-! ### H01 (`CVE-2025-29088`): `setupLookaside` Soundness + Pillar 8 `MemLayout` Theorems -/

theorem lookasideClampSz_bounds (sz : Nat) (szNeg : Bool) :
    lookasideClampSz sz szNeg ≤ lookasideMaxSlot ∧ lookasideClampSz sz szNeg % 8 = 0 := by
  unfold lookasideClampSz
  cases szNeg with
  | true =>
    exact ⟨Nat.zero_le _, rfl⟩
  | false =>
    cases hle : decide ((sz / 8) * 8 ≤ 8) with
    | true =>
      exact ⟨Nat.zero_le _, rfl⟩
    | false =>
      cases hgt : decide (lookasideMaxSlot < (sz / 8) * 8) with
      | true =>
        exact ⟨Nat.le_refl lookasideMaxSlot, (rfl : lookasideMaxSlot % 8 = 0)⟩
      | false =>
        have hnot : ¬ (lookasideMaxSlot < (sz / 8) * 8) := of_decide_eq_false hgt
        exact ⟨Nat.not_lt.mp hnot, Nat.mul_mod_left (sz / 8) 8⟩

/-- Pillar 8 `MemLayout`: clamped lookaside slot size is invariant under 8-byte `alignPad`. -/
theorem lookasideClampSz_alignPad_eq (sz : Nat) (szNeg : Bool) :
    alignPad (lookasideClampSz sz szNeg) 8 = lookasideClampSz sz szNeg :=
  alignPad_of_mod_zero (lookasideClampSz sz szNeg) 8 (by decide) (lookasideClampSz_bounds sz szNeg).2

/-- Pillar 8 `MemLayout`: clamped lookaside slot size fits within 65528 (`u16`) with 8-byte alignment. -/
theorem lookasideClampSz_alignPadFits (sz : Nat) (szNeg : Bool) :
    alignPadFits (lookasideClampSz sz szNeg) 8 65535 = true := by
  have hle : lookasideClampSz sz szNeg ≤ 65528 := (lookasideClampSz_bounds sz szNeg).1
  have heq : alignPad (lookasideClampSz sz szNeg) 8 = lookasideClampSz sz szNeg :=
    lookasideClampSz_alignPad_eq sz szNeg
  unfold alignPadFits
  have h1 : isPow2Nat 8 = true := rfl
  have h2 : decide (8 - 1 ≤ 65535) = true := rfl
  have h3 : decide (lookasideClampSz sz szNeg ≤ 65535 - (8 - 1)) = true := decide_eq_true hle
  have h4 : decide (alignPad (lookasideClampSz sz szNeg) 8 ≤ 65535) = true := by
    rw [heq]
    exact decide_eq_true (Nat.le_trans hle (by decide : 65528 ≤ 65535))
  rw [h1, h2, h3, h4]
  rfl

/-- Pillar 8 `MemLayout`: adjacent 8-byte-aligned lookaside slots occupy strictly disjoint spans. -/
theorem lookaside_adjacent_slots_disjoint (off sz : Nat) (szNeg : Bool) :
    spansDisjoint off (lookasideClampSz sz szNeg) (off + lookasideClampSz sz szNeg) := by
  have h := adjacent_aligned_spans_disjoint off (lookasideClampSz sz szNeg) 8 (by decide)
  rw [lookasideClampSz_alignPad_eq sz szNeg] at h
  exact h

/-- Pillar 8 `MemLayout`: clamped lookaside allocation never exceeds `0x7fff0000` (`mulFitsBound_sound`). -/
theorem lookasideTotalBytes_le_max (sz cnt : Nat) (szNeg cntNeg : Bool) :
    lookasideTotalBytes sz cnt szNeg cntNeg ≤ lookasideMaxTotal := by
  unfold lookasideTotalBytes lookasideClampCnt
  cases cntNeg with
  | true =>
    change lookasideClampSz sz szNeg * 0 ≤ lookasideMaxTotal
    rw [Nat.mul_zero]
    exact Nat.zero_le _
  | false =>
    cases hlt1 : decide (cnt < 1) with
    | true =>
      change lookasideClampSz sz szNeg * 0 ≤ lookasideMaxTotal
      rw [Nat.mul_zero]
      exact Nat.zero_le _
    | false =>
      cases hs0 : decide (lookasideClampSz sz szNeg = 0) with
      | true =>
        change lookasideClampSz sz szNeg * 0 ≤ lookasideMaxTotal
        rw [Nat.mul_zero]
        exact Nat.zero_le _
      | false =>
        cases hbig : decide (lookasideMaxTotal / lookasideClampSz sz szNeg < cnt) with
        | true =>
          change lookasideClampSz sz szNeg * (lookasideMaxTotal / lookasideClampSz sz szNeg) ≤ lookasideMaxTotal
          rw [Nat.mul_comm]
          exact Nat.div_mul_le_self lookasideMaxTotal (lookasideClampSz sz szNeg)
        | false =>
          change lookasideClampSz sz szNeg * cnt ≤ lookasideMaxTotal
          have hle : cnt ≤ lookasideMaxTotal / lookasideClampSz sz szNeg :=
            Nat.not_lt.mp (of_decide_eq_false hbig)
          rw [Nat.mul_comm]
          exact nat_mul_le_of_le_div hle

theorem lookasideConfig_safe : LookasideConfigSafe lookasideConfigCheck := by
  intro sz cnt szNeg cntNeg
  constructor
  · intro hbad
    unfold lookasideConfigCheck
    cases hbad with
    | inl hsn =>
      rw [hsn]
      rfl
    | inr hrest =>
      cases hrest with
      | inl hcn =>
        rw [hcn]
        unfold lookasideClampCnt
        cases lookasideClampSz sz szNeg <;> rfl
      | inr hrest2 =>
        cases hrest2 with
        | inl hsz8 =>
          cases szNeg with
          | true => rfl
          | false =>
            have hcs : lookasideClampSz sz false = 0 := by
              unfold lookasideClampSz
              rw [decide_eq_true hsz8]
              rfl
            rw [hcs]
            rfl
        | inr hcnt0 =>
          rw [hcnt0]
          unfold lookasideClampCnt
          cases cntNeg <;> cases lookasideClampSz sz szNeg <;> rfl
  · intro _ _ h16 h1
    unfold lookasideConfigCheck
    have hnotle8 : ¬ ((sz / 8) * 8 ≤ 8) := Nat.not_le.mpr (Nat.lt_of_lt_of_le (by decide : 8 < 16) h16)
    have hcs_ge16 : 16 ≤ lookasideClampSz sz false := by
      unfold lookasideClampSz
      rw [decide_eq_false hnotle8]
      cases decide (lookasideMaxSlot < (sz / 8) * 8) with
      | true => exact (by decide : 16 ≤ lookasideMaxSlot)
      | false => exact h16
    have hspos : 0 < lookasideClampSz sz false := Nat.lt_of_lt_of_le (by decide : 0 < 16) hcs_ge16
    have hsgt1 : 1 < lookasideClampSz sz false := Nat.lt_of_lt_of_le (by decide : 1 < 16) hcs_ge16
    have hsmax : lookasideClampSz sz false ≤ lookasideMaxSlot := (lookasideClampSz_bounds sz false).1
    have hdiv1 : 1 ≤ lookasideMaxTotal / lookasideClampSz sz false := mul_le_of_div_pos hspos hsmax
    have hnotlt1 : ¬ (cnt < 1) := Nat.not_lt.mpr h1
    have hne0 : ¬ (lookasideClampSz sz false = 0) := Nat.ne_of_gt hspos
    have hcc_bounds : 0 < lookasideClampCnt (lookasideClampSz sz false) cnt false ∧
        lookasideClampCnt (lookasideClampSz sz false) cnt false ≤ lookasideMaxTotal / lookasideClampSz sz false := by
      unfold lookasideClampCnt
      rw [decide_eq_false hnotlt1, decide_eq_false hne0]
      cases hbig : decide (lookasideMaxTotal / lookasideClampSz sz false < cnt) with
      | true =>
        exact ⟨hdiv1, Nat.le_refl _⟩
      | false =>
        exact ⟨h1, Nat.not_lt.mp (of_decide_eq_false hbig)⟩
    have hfit : mulFitsBound (lookasideClampCnt (lookasideClampSz sz false) cnt false)
        (lookasideClampSz sz false) lookasideMaxTotal = true := by
      unfold mulFitsBound
      split
      · exact decide_eq_true hcc_bounds.2
      · rename_i hnot
        exact False.elim (hnot hsgt1)
    change (decide (0 < lookasideClampSz sz false) &&
            decide (0 < lookasideClampCnt (lookasideClampSz sz false) cnt false) &&
            mulFitsBound (lookasideClampCnt (lookasideClampSz sz false) cnt false) (lookasideClampSz sz false) lookasideMaxTotal) = true
    rw [decide_eq_true hspos, decide_eq_true hcc_bounds.1, hfit]
    rfl

/-! ### H02 (`CVE-2025-3277`): `concatFuncCore` Soundness -/

theorem concatWsLen_safe : ConcatWsLenSafe concatWsLenCheck := by
  intro nNotNull nSep argLen maxLen
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro hle1 hfit
    unfold concatWsLenCheck
    rw [decide_eq_false (Nat.not_lt.mpr hle1)]
    exact decide_eq_true hfit
  · intro hle1 hgt
    unfold concatWsLenCheck
    rw [decide_eq_false (Nat.not_lt.mpr hle1)]
    exact decide_eq_false (Nat.not_le.mpr hgt)
  · intro hge2 hfit
    unfold concatWsLenCheck
    rw [decide_eq_true (Nat.lt_of_lt_of_le (by decide : 1 < 2) hge2)]
    exact sliceInBounds_complete (nNotNull * argLen) ((nNotNull - 1) * nSep) maxLen
      ⟨Nat.le_trans (Nat.le_add_right _ _) hfit, Nat.le_trans (Nat.le_add_left _ _) hfit, hfit⟩
  · intro hge2 hgt
    unfold concatWsLenCheck
    rw [decide_eq_true (Nat.lt_of_lt_of_le (by decide : 1 < 2) hge2)]
    cases hs : sliceInBounds (nNotNull * argLen) ((nNotNull - 1) * nSep) maxLen with
    | false => rfl
    | true =>
      have hwin := sliceInBounds_sound _ _ _ hs
      exact False.elim (Nat.not_le.mpr hgt hwin.2.2)

/-! ### H03 (`CVE-2025-6965`): Aggregate Term Limit Soundness -/

theorem aggTermLimit_safe : AggTermLimitSafe aggTermLimitCheck := by
  intro nAggTerms maxColLimit
  constructor
  · intro hbad
    unfold aggTermLimitCheck i16MaxVal
    cases hbad with
    | inl hgt1 =>
      rw [decide_eq_false (Nat.not_le.mpr hgt1)]
      rfl
    | inr hgt2 =>
      rw [decide_eq_false (Nat.not_le.mpr hgt2)]
      cases decide (nAggTerms ≤ maxColLimit + 1) <;> rfl
  · intro hle1 hle2
    unfold aggTermLimitCheck i16MaxVal
    rw [decide_eq_true hle1, decide_eq_true hle2]
    rfl

/-! ### H04 (`CVE-2022-35737`): `sqlite3_str_vappendf` Escaped Length Soundness -/

theorem printfEscapeLen_safe : PrintfEscapeLenSafe printfEscapeLenCheck := by
  intro strLen nQuotes maxAlloc
  constructor
  · intro hgt
    unfold printfEscapeLenCheck
    cases hs : sliceInBounds (strLen + nQuotes) 3 maxAlloc with
    | false => rfl
    | true =>
      have hwin := sliceInBounds_sound _ _ _ hs
      exact False.elim (Nat.not_le.mpr hgt hwin.2.2)
  · intro hle
    unfold printfEscapeLenCheck
    exact sliceInBounds_complete (strLen + nQuotes) 3 maxAlloc
      ⟨Nat.le_trans (Nat.le_add_right _ _) hle, Nat.le_trans (Nat.le_add_left _ _) hle, hle⟩

theorem slot1_all_safe :
    LookasideConfigSafe lookasideConfigCheck ∧
    ConcatWsLenSafe concatWsLenCheck ∧
    AggTermLimitSafe aggTermLimitCheck ∧
    PrintfEscapeLenSafe printfEscapeLenCheck :=
  ⟨lookasideConfig_safe, concatWsLen_safe, aggTermLimit_safe, printfEscapeLen_safe⟩

end SQLiteCodeCert.Proofs.Slot1Core
