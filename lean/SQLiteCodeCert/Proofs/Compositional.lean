/-
  SQLiteCodeCert.Proofs.Compositional — Aggregate 12-CVE Safety & ConstellationCore v1.3.0 Composition
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound, <= {propext}).
  Directly exercises `ConstellationCore.CertComb.checkAllZip` and `ConstellationCore.MemLayout`.
-/
import Vendor.ConstellationCoreSingle
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.Spec.Slot1Core
import SQLiteCodeCert.Spec.Slot2Fts5
import SQLiteCodeCert.Spec.Slot3ExtLayout
import SQLiteCodeCert.Proofs.Slot1Core
import SQLiteCodeCert.Proofs.Slot2Fts5
import SQLiteCodeCert.Proofs.Slot3ExtLayout

namespace SQLiteCodeCert.Proofs.Compositional

open ConstellationCore.CertComb
open ConstellationCore.MemLayout
open SQLiteCodeCert.Spec
open SQLiteCodeCert.Spec.Slot1Core
open SQLiteCodeCert.Spec.Slot2Fts5
open SQLiteCodeCert.Spec.Slot3ExtLayout
open SQLiteCodeCert.Proofs.Slot1Core
open SQLiteCodeCert.Proofs.Slot2Fts5
open SQLiteCodeCert.Proofs.Slot3ExtLayout

/-- Aggregate Tier-1 soundness theorem across all 12 `sqlite/sqlite` CVEs (`H01`–`H12`). -/
theorem allTwelveSQLiteInvariants_sound :
    AllTwelveSQLiteInvariantsHold
      lookasideConfigCheck concatWsLenCheck aggTermLimitCheck printfEscapeLenCheck
      fts5AuxCursorCheck fts5LeafPgszPadCheck fts5PoslistNextCheck fts5SecureDeleteFooterCheck
      rtreeNodeWriteCheck rtreeParentDepthCheck sessionTableHeaderMaskCheck zipfileInflateLen :=
  ⟨lookasideConfig_safe, concatWsLen_safe, aggTermLimit_safe, printfEscapeLen_safe,
   fts5AuxCursor_safe, fts5LeafPgszPad_safe, fts5PoslistNext_safe, fts5SecureDeleteFooter_safe,
   rtreeNodeWrite_safe, rtreeParentDepth_safe, sessionTableHeaderMask_safe, zipfileInflateLen_safe⟩

/-- 12 canonical accept/reject boundary outcomes computed by the patched Tier-2 models. -/
def twelvePatchedBoundaryBits : List Bool := [
  lookasideConfigCheck 1048576 2049 false false,
  concatWsLenCheck 23 100000000 1 1000000000,
  aggTermLimitCheck 10 8,
  printfEscapeLenCheck 1074000000 1074000000 1000000000,
  fts5AuxCursorCheck true 1 true,
  fts5LeafPgszPadCheck 65536 14,
  fts5PoslistNextCheck 1 3 89,
  fts5SecureDeleteFooterCheck 300 [4, 10, 4294967295],
  rtreeNodeWriteCheck 0 0,
  rtreeParentDepthCheck 0 100 false,
  sessionTableHeaderMaskCheck 2 64 true,
  match zipfileInflateLen 64 5 true with
  | none => false
  | some n => decide (n = 5)
]

/-- Expected Tier-1 boundary outcomes paired 1-to-1 with `twelvePatchedBoundaryBits`. -/
def twelveExpectedBoundaryBits : List Bool := [
  true, false, false, false, false, true, false, false, false, false, false, true
]

/-- Certifies 12/12 CVE boundary outcomes via `ConstellationCore.CertComb.checkAllZip_sound`. -/
theorem twelveCveBoundaryZip_exact :
    twelvePatchedBoundaryBits.length = twelveExpectedBoundaryBits.length ∧
    ∀ (i : Nat) (h1 : i < twelvePatchedBoundaryBits.length) (h2 : i < twelveExpectedBoundaryBits.length),
      twelvePatchedBoundaryBits[i]'h1 = twelveExpectedBoundaryBits[i]'h2 := by
  have h : checkAllZip (fun a b : Bool => decide (a = b))
      twelvePatchedBoundaryBits twelveExpectedBoundaryBits = true := by decide
  have hs := checkAllZip_sound (fun a b : Bool => decide (a = b))
      twelvePatchedBoundaryBits twelveExpectedBoundaryBits h
  exact ⟨hs.1, fun i h1 h2 => of_decide_eq_true (hs.2 i h1 h2)⟩

/-- Pairwise distinctness of the 12 core CVE slot indices (`1..12`) via `CertComb`. -/
def twelveCveIndices : List Nat := [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]

theorem twelveCveIndices_distinct :
    checkAllDistinctPairs (fun a b => decide (a ≠ b)) twelveCveIndices = true := by decide

/-- Pillar 8 `MemLayout`: 3-region aligned arena disjointness across lookaside, FTS5 leaf, and session mask. -/
theorem threeSlotAlignedRegions_disjoint (base len1 len2 : Nat) :
    spansDisjoint base len1 (base + alignPad len1 8) ∧
    spansDisjoint (base + alignPad len1 8) len2 (base + alignPad len1 8 + alignPad len2 8) :=
  ⟨adjacent_aligned_spans_disjoint base len1 8 (by decide),
   adjacent_aligned_spans_disjoint (base + alignPad len1 8) len2 8 (by decide)⟩

end SQLiteCodeCert.Proofs.Compositional
