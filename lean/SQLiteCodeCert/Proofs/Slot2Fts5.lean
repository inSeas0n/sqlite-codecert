/-
  SQLiteCodeCert.Proofs.Slot2Fts5 — Soundness & MemLayout/ByteSec Proofs for Slot 2 (`H05`–`H08`)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound, <= {propext}).
  Consumes `ConstellationCore.MemLayout` (`alignPadFits_sound`, `adjacent_aligned_spans_disjoint`)
  and `ConstellationCore.ByteSec` (`sliceInBounds_sound`, `sliceInBounds_complete`).
-/
import Vendor.ConstellationCoreSingle
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.Spec.Slot2Fts5

namespace SQLiteCodeCert.Proofs.Slot2Fts5

open ConstellationCore.ByteSec
open ConstellationCore.MemLayout
open SQLiteCodeCert.Spec
open SQLiteCodeCert.Spec.Slot2Fts5

/-! ### H05 (`CVE-2026-152923`): FTS5 Auxiliary EOF Cursor Guard -/

theorem fts5AuxCursor_safe : Fts5AuxCursorSafe fts5AuxCursorCheck := by
  intro hasCursor planKind isEof
  constructor
  · intro hbad
    unfold fts5AuxCursorCheck
    cases hbad with
    | inl hnc =>
      rw [hnc]
      rfl
    | inr hrest =>
      cases hrest with
      | inl hp0 =>
        rw [hp0]
        cases hasCursor <;> cases isEof <;> rfl
      | inr hrest2 =>
        cases hrest2 with
        | inl hp2 =>
          rw [hp2]
          cases hasCursor <;> cases isEof <;> rfl
        | inr heof =>
          rw [heof]
          cases hasCursor <;> rfl
  · intro _ hp0 hp2 _
    unfold fts5AuxCursorCheck
    rw [decide_eq_false hp0, decide_eq_false hp2]
    rfl

/-! ### H06 (`CVE-2026-154739`): FTS5 `pgsz` 16-bit Leaf Cap + `NEAR` Zero-Padding -/

theorem fts5EffectivePgsz_le_cap (reqPgsz : Nat) :
    fts5EffectivePgsz reqPgsz ≤ fts5MaxU16 - fts5DataPadding := by
  unfold fts5EffectivePgsz
  change (if decide (fts5MaxU16 - fts5DataPadding < reqPgsz) = true then fts5MaxU16 - fts5DataPadding else reqPgsz) ≤ fts5MaxU16 - fts5DataPadding
  cases hgt : decide (fts5MaxU16 - fts5DataPadding < reqPgsz) with
  | true => exact Nat.le_refl _
  | false => exact Nat.not_lt.mp (of_decide_eq_false hgt)

theorem fts5EffectivePgsz_plus_extra_le_u16 (reqPgsz leafExtra : Nat) (hex : leafExtra ≤ fts5DataPadding) :
    fts5EffectivePgsz reqPgsz + leafExtra ≤ fts5MaxU16 := by
  have h1 := Nat.add_le_add (fts5EffectivePgsz_le_cap reqPgsz) hex
  exact Nat.le_trans h1 (by decide : (fts5MaxU16 - fts5DataPadding) + fts5DataPadding ≤ fts5MaxU16)

theorem fts5LeafPgszPad_safe : Fts5LeafPgszPadSafe fts5LeafPgszPadCheck := by
  intro reqPgsz leafExtra
  constructor
  · intro hbad
    unfold fts5LeafPgszPadCheck fts5MinPgsz fts5MaxPgszReq fts5DataPadding
    cases hbad with
    | inl hlt32 =>
      rw [decide_eq_false (Nat.not_le.mpr hlt32)]
      rfl
    | inr hrest =>
      cases hrest with
      | inl hgt64k =>
        rw [decide_eq_false (Nat.not_le.mpr hgt64k)]
        cases decide (32 ≤ reqPgsz) <;> rfl
      | inr hgt20 =>
        rw [decide_eq_false (Nat.not_le.mpr hgt20)]
        cases decide (32 ≤ reqPgsz) <;> cases decide (reqPgsz ≤ 65536) <;> rfl
  · intro hge32 hle64k hle20
    have hsum : fts5EffectivePgsz reqPgsz + leafExtra ≤ fts5MaxU16 :=
      fts5EffectivePgsz_plus_extra_le_u16 reqPgsz leafExtra hle20
    have hsib : sliceInBounds (fts5EffectivePgsz reqPgsz) leafExtra fts5MaxU16 = true :=
      sliceInBounds_complete _ _ _
        ⟨Nat.le_trans (Nat.le_add_right _ _) hsum, Nat.le_trans (Nat.le_add_left _ _) hsum, hsum⟩
    unfold fts5LeafPgszPadCheck
    rw [hsib]
    unfold fts5MinPgsz fts5MaxPgszReq fts5DataPadding
    rw [decide_eq_true hge32, decide_eq_true hle64k, decide_eq_true hle20]
    rfl

/-- Pillar 8 `MemLayout`: `fts5ExprNearTest` padded buffer fits within capacity with 8-byte alignment. -/
theorem fts5NearPoslistBuf_sound (nData cap : Nat) (h : fts5NearPoslistBufFits nData cap = true) :
    nData + fts5DataZeroPadding ≤ alignPad (nData + fts5DataZeroPadding) fts5DataZeroPadding ∧
    alignPad (nData + fts5DataZeroPadding) fts5DataZeroPadding ≤ cap := by
  have hs := alignPadFits_sound (nData + fts5DataZeroPadding) fts5DataZeroPadding cap h
  exact ⟨alignPad_ge_self (nData + fts5DataZeroPadding) fts5DataZeroPadding hs.1.1, hs.2.2⟩

/-! ### H07 (`CVE-2026-154740`): `sqlite3Fts5PoslistNext64` Overrun Guard -/

theorem fts5PoslistNext_safe : Fts5PoslistNextSafe fts5PoslistNextCheck := by
  intro poslistLen cursorAfterCol posVal
  constructor
  · intro hbad
    unfold fts5PoslistNextCheck
    cases hbad with
    | inl hlt2 =>
      rw [decide_eq_false (Nat.not_le.mpr hlt2)]
      rfl
    | inr hgt =>
      rw [decide_eq_false (Nat.not_le.mpr hgt)]
      cases decide (2 ≤ posVal) <;> rfl
  · intro hge2 hle
    unfold fts5PoslistNextCheck
    rw [decide_eq_true hge2, decide_eq_true hle]
    rfl

/-! ### H08 (`CVE-2026-119374`): `fts5DoSecureDelete` Footer Offset Bounds -/

theorem fts5FooterLoop_exact (nPg : Nat) :
    ∀ (deltas : List Nat) (acc : Nat),
      (nPg < acc + deltaSum deltas → fts5FooterLoop nPg acc deltas = false) ∧
      (acc + deltaSum deltas ≤ nPg → fts5FooterLoop nPg acc deltas = true)
  | [], acc => by
    unfold fts5FooterLoop deltaSum
    rw [Nat.add_zero]
    constructor
    · intro hgt
      cases hs : sliceInBounds acc 0 nPg with
      | false => rfl
      | true =>
        have hw := sliceInBounds_sound acc 0 nPg hs
        exact False.elim (Nat.not_le.mpr hgt hw.1)
    · intro hle
      exact sliceInBounds_complete acc 0 nPg ⟨hle, Nat.zero_le nPg, by rw [Nat.add_zero]; exact hle⟩
  | d :: ds, acc => by
    unfold fts5FooterLoop deltaSum
    have ih := fts5FooterLoop_exact nPg ds (acc + d)
    constructor
    · intro hgt
      cases hstep : decide (nPg < acc + d) with
      | true => rfl
      | false =>
        rw [Nat.add_assoc] at ih
        exact ih.1 hgt
    · intro hle
      have hstep_le : acc + d ≤ nPg := by
        have h1 : acc + d ≤ (acc + d) + deltaSum ds := Nat.le_add_right _ _
        rw [Nat.add_assoc] at h1
        exact Nat.le_trans h1 hle
      rw [decide_eq_false (Nat.not_lt.mpr hstep_le)]
      exact ih.2 (by rw [Nat.add_assoc]; exact hle)

theorem fts5SecureDeleteFooter_safe : Fts5SecureDeleteFooterSafe fts5SecureDeleteFooterCheck := by
  intro nPg deltas
  have h := fts5FooterLoop_exact nPg deltas 0
  rw [Nat.zero_add] at h
  exact h

theorem slot2_all_safe :
    Fts5AuxCursorSafe fts5AuxCursorCheck ∧
    Fts5LeafPgszPadSafe fts5LeafPgszPadCheck ∧
    Fts5PoslistNextSafe fts5PoslistNextCheck ∧
    Fts5SecureDeleteFooterSafe fts5SecureDeleteFooterCheck :=
  ⟨fts5AuxCursor_safe, fts5LeafPgszPad_safe, fts5PoslistNext_safe, fts5SecureDeleteFooter_safe⟩

end SQLiteCodeCert.Proofs.Slot2Fts5
