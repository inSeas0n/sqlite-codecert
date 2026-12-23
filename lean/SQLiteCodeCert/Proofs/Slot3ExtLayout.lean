/-
  SQLiteCodeCert.Proofs.Slot3ExtLayout — Soundness, Protocol & MemLayout Proofs for Slot 3 (`H09`–`H12`)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound, <= {propext}).
  Consumes `ConstellationCore.Protocol` (`Reachable`, `inv_holds_all_reachable`),
  `ConstellationCore.MemLayout` (`alignPad`, `spansDisjoint`, `adjacent_aligned_spans_disjoint`),
  `ConstellationCore.CertComb` (`checkAllZip`, `checkAllZip_sound`), and `ConstellationCore.ByteSec`.
-/
import Vendor.ConstellationCoreSingle
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.Spec.Slot3ExtLayout

namespace SQLiteCodeCert.Proofs.Slot3ExtLayout

open ConstellationCore.ByteSec
open ConstellationCore.CertComb
open ConstellationCore.MemLayout
open ConstellationCore.Protocol
open SQLiteCodeCert.Spec
open SQLiteCodeCert.Spec.Slot3ExtLayout

/-! ### H09 (`CVE-2026-119378`): R-Tree `nodeWrite` Zero-Rowid Guard -/

theorem rtreeNodeWrite_safe : RtreeNodeWriteSafe rtreeNodeWriteCheck := by
  intro priorNodeId lastInsertRowid
  refine ⟨?_, ?_, ?_⟩
  · intro _ _
    rfl
  · intro _ hpos
    unfold rtreeNodeWriteCheck
    exact decide_eq_true hpos
  · intro hpos
    unfold rtreeNodeWriteCheck
    rw [decide_eq_false (Nat.ne_of_gt hpos)]
    rfl

/-! ### H10 (`CVE-2026-156328`): R-Tree `fixLeafParent` Depth Bound + `Protocol.TransSys` Reachability -/

theorem rtreeParentDepth_safe : RtreeParentDepthSafe rtreeParentDepthCheck := by
  intro treeDepth chainLen hasLoop
  constructor
  · intro hbad
    unfold rtreeParentDepthCheck
    cases hbad with
    | inl hloop =>
      rw [hloop]
      rfl
    | inr hgt =>
      cases hasLoop with
      | true => rfl
      | false => exact decide_eq_false (Nat.not_le.mpr hgt)
  · intro _ hle
    unfold rtreeParentDepthCheck
    exact decide_eq_true hle

/-- Inductive reachability bound via `ConstellationCore.Protocol.inv_holds_all_reachable`:
    no parent-chain walk in `fixLeafParent` can exceed `treeDepth + 1` nodes. -/
theorem rtreeWalk_bounded (treeDepth : Nat) :
    ∀ s, Reachable (rtreeWalkSys treeDepth) s → s.chainLen ≤ treeDepth + 1 :=
  inv_holds_all_reachable (rtreeWalkSys treeDepth) (fun s => s.chainLen ≤ treeDepth + 1)
    ⟨fun s hinit => by
       change s.chainLen = 0 at hinit
       change s.chainLen ≤ treeDepth + 1
       rw [hinit]
       exact Nat.zero_le _,
     fun s s' _ hstep => by
       change s.chainLen ≤ treeDepth ∧ s'.chainLen = s.chainLen + 1 at hstep
       change s'.chainLen ≤ treeDepth + 1
       rw [hstep.2]
       exact Nat.succ_le_succ hstep.1⟩

/-! ### H11 (`CVE-2026-119379`): Session `bNew` Header Re-Init, `CertComb.checkAllZip` & `MemLayout` -/

theorem sessionTableHeaderMask_safe : SessionTableHeaderMaskSafe sessionTableHeaderMaskCheck := by
  intro tableNCols hdr2Cols repeatedSameName
  constructor
  · intro hbad
    unfold sessionTableHeaderMaskCheck
    cases hbad with
    | inl h0 =>
      rw [h0]
      rfl
    | inr hne =>
      rw [decide_eq_false hne]
      cases decide (0 < tableNCols) <;> rfl
  · intro hpos
    unfold sessionTableHeaderMaskCheck
    rw [decide_eq_true hpos, decide_eq_true rfl]
    rfl

/-- `ConstellationCore.CertComb.checkAllZip_sound`: verified PK-flag lists match at every column index. -/
theorem sessionPkFlagsMatch_sound (schemaPks hdrPks : List Bool)
    (h : sessionPkFlagsMatch schemaPks hdrPks = true) :
    schemaPks.length = hdrPks.length ∧
    ∀ (i : Nat) (hx : i < schemaPks.length) (hy : i < hdrPks.length),
      schemaPks[i] = hdrPks[i] := by
  have hs := checkAllZip_sound (fun a b : Bool => decide (a = b)) schemaPks hdrPks h
  exact ⟨hs.1, fun i hx hy => of_decide_eq_true (hs.2 i hx hy)⟩

/-- Pillar 8 `MemLayout`: `aUpdateMask` (`nCol` bytes) and the aligned `azCol` pointer array are disjoint. -/
theorem sessionMask_azCol_disjoint (baseOff nCol : Nat) :
    spansDisjoint baseOff nCol (baseOff + sessionMaskAlignedBytes nCol) :=
  adjacent_aligned_spans_disjoint baseOff nCol 8 (by decide)

/-! ### H12 (`CVE-2025-70873`): `zipfileInflate` Exact `str.total_out` Length -/

theorem zipfileInflateLen_safe : ZipfileInflateLenSafe zipfileInflateLen := by
  intro declaredOut actualOut validDeflate
  constructor
  · intro hbad
    unfold zipfileInflateLen
    cases hbad with
    | inl hinv =>
      rw [hinv]
      rfl
    | inr hgt =>
      cases validDeflate with
      | false => rfl
      | true =>
        cases hs : sliceInBounds 0 actualOut declaredOut with
        | false => rfl
        | true =>
          have hw := sliceInBounds_sound 0 actualOut declaredOut hs
          exact False.elim (Nat.not_le.mpr hgt hw.2.1)
  · intro _ hle
    unfold zipfileInflateLen
    have hs : sliceInBounds 0 actualOut declaredOut = true :=
      sliceInBounds_complete 0 actualOut declaredOut
        ⟨Nat.zero_le _, hle, by rw [Nat.zero_add]; exact hle⟩
    rw [hs]
    rfl

theorem slot3_all_safe :
    RtreeNodeWriteSafe rtreeNodeWriteCheck ∧
    RtreeParentDepthSafe rtreeParentDepthCheck ∧
    SessionTableHeaderMaskSafe sessionTableHeaderMaskCheck ∧
    ZipfileInflateLenSafe zipfileInflateLen :=
  ⟨rtreeNodeWrite_safe, rtreeParentDepth_safe, sessionTableHeaderMask_safe, zipfileInflateLen_safe⟩

end SQLiteCodeCert.Proofs.Slot3ExtLayout
