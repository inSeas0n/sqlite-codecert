/-
  Challenge — Palomar Mirror of Headline Slot Theorems, Pillar 8 MemLayout Composition & 12 CVE Disproofs
  Contains 30 anonymous `example` mirrors and 39 `#guard_msgs (whitespace := lax) in #print axioms`
  axiom-ceiling pins confirming every theorem stays strictly <= {propext}
  (29 zero-axiom `[]`, 10 `[propext]`, 0 Classical.choice, 0 Quot.sound, 0 sorryAx, 0 native_decide).
-/
import SQLiteCodeCert

open ConstellationCore.MemLayout
open ConstellationCore.Protocol
open SQLiteCodeCert.Spec
open SQLiteCodeCert.Spec.Slot1Core
open SQLiteCodeCert.Spec.Slot2Fts5
open SQLiteCodeCert.Spec.Slot3ExtLayout
open SQLiteCodeCert.Proofs.Slot1Core
open SQLiteCodeCert.Proofs.Slot2Fts5
open SQLiteCodeCert.Proofs.Slot3ExtLayout
open SQLiteCodeCert.Proofs.Compositional
open SQLiteCodeCert.BugInjection

/-! ### Part 1: 12 Patched `sqlite/sqlite` CVE Headline Soundness Mirrors -/

example : LookasideConfigSafe lookasideConfigCheck := lookasideConfig_safe
example : ConcatWsLenSafe concatWsLenCheck := concatWsLen_safe
example : AggTermLimitSafe aggTermLimitCheck := aggTermLimit_safe
example : PrintfEscapeLenSafe printfEscapeLenCheck := printfEscapeLen_safe
example : Fts5AuxCursorSafe fts5AuxCursorCheck := fts5AuxCursor_safe
example : Fts5LeafPgszPadSafe fts5LeafPgszPadCheck := fts5LeafPgszPad_safe
example : Fts5PoslistNextSafe fts5PoslistNextCheck := fts5PoslistNext_safe
example : Fts5SecureDeleteFooterSafe fts5SecureDeleteFooterCheck := fts5SecureDeleteFooter_safe
example : RtreeNodeWriteSafe rtreeNodeWriteCheck := rtreeNodeWrite_safe
example : RtreeParentDepthSafe rtreeParentDepthCheck := rtreeParentDepth_safe
example : SessionTableHeaderMaskSafe sessionTableHeaderMaskCheck := sessionTableHeaderMask_safe
example : ZipfileInflateLenSafe zipfileInflateLen := zipfileInflateLen_safe

/-! ### Part 2: ConstellationCore v1.3.0 Pillar 8 `MemLayout`, `CertComb.checkAllZip` & `Protocol` Mirrors -/

example (sz : Nat) (szNeg : Bool) : alignPadFits (lookasideClampSz sz szNeg) 8 65535 = true :=
  lookasideClampSz_alignPadFits sz szNeg

example (off sz : Nat) (szNeg : Bool) :
    spansDisjoint off (lookasideClampSz sz szNeg) (off + lookasideClampSz sz szNeg) :=
  lookaside_adjacent_slots_disjoint off sz szNeg

example (treeDepth : Nat) : ∀ s, Reachable (rtreeWalkSys treeDepth) s → s.chainLen ≤ treeDepth + 1 :=
  rtreeWalk_bounded treeDepth

example (baseOff nCol : Nat) : spansDisjoint baseOff nCol (baseOff + sessionMaskAlignedBytes nCol) :=
  sessionMask_azCol_disjoint baseOff nCol

example :
    AllTwelveSQLiteInvariantsHold
      lookasideConfigCheck concatWsLenCheck aggTermLimitCheck printfEscapeLenCheck
      fts5AuxCursorCheck fts5LeafPgszPadCheck fts5PoslistNextCheck fts5SecureDeleteFooterCheck
      rtreeNodeWriteCheck rtreeParentDepthCheck sessionTableHeaderMaskCheck zipfileInflateLen :=
  allTwelveSQLiteInvariants_sound

example :
    ¬ LookasideConfigSafe Historical.H01.buggyLookasideConfigCheck ∧
    ¬ ConcatWsLenSafe Historical.H02.buggyConcatWsLenCheck ∧
    ¬ AggTermLimitSafe Historical.H03.buggyAggTermLimitCheck ∧
    ¬ PrintfEscapeLenSafe Historical.H04.buggyPrintfEscapeLenCheck ∧
    ¬ Fts5AuxCursorSafe Historical.H05.buggyFts5AuxCursorCheck ∧
    ¬ Fts5LeafPgszPadSafe Historical.H06.buggyFts5LeafPgszPadCheck ∧
    ¬ Fts5PoslistNextSafe Historical.H07.buggyFts5PoslistNextCheck ∧
    ¬ Fts5SecureDeleteFooterSafe Historical.H08.buggyFts5SecureDeleteFooterCheck ∧
    ¬ RtreeNodeWriteSafe Historical.H09.buggyRtreeNodeWriteCheck ∧
    ¬ RtreeParentDepthSafe Historical.H10.buggyRtreeParentDepthCheck ∧
    ¬ SessionTableHeaderMaskSafe Historical.H11.buggySessionTableHeaderMaskCheck ∧
    ¬ ZipfileInflateLenSafe Historical.H12.buggyZipfileInflateLen :=
  allTwelveHistoricalBugsDisproved

/-! ### Part 3: 12 Historical CVE Disproof Mirrors (Non-Vacuity) -/

example : ¬ LookasideConfigSafe Historical.H01.buggyLookasideConfigCheck := Historical.H01.buggy_not_safe
example : ¬ ConcatWsLenSafe Historical.H02.buggyConcatWsLenCheck := Historical.H02.buggy_not_safe
example : ¬ AggTermLimitSafe Historical.H03.buggyAggTermLimitCheck := Historical.H03.buggy_not_safe
example : ¬ PrintfEscapeLenSafe Historical.H04.buggyPrintfEscapeLenCheck := Historical.H04.buggy_not_safe
example : ¬ Fts5AuxCursorSafe Historical.H05.buggyFts5AuxCursorCheck := Historical.H05.buggy_not_safe
example : ¬ Fts5LeafPgszPadSafe Historical.H06.buggyFts5LeafPgszPadCheck := Historical.H06.buggy_not_safe
example : ¬ Fts5PoslistNextSafe Historical.H07.buggyFts5PoslistNextCheck := Historical.H07.buggy_not_safe
example : ¬ Fts5SecureDeleteFooterSafe Historical.H08.buggyFts5SecureDeleteFooterCheck := Historical.H08.buggy_not_safe
example : ¬ RtreeNodeWriteSafe Historical.H09.buggyRtreeNodeWriteCheck := Historical.H09.buggy_not_safe
example : ¬ RtreeParentDepthSafe Historical.H10.buggyRtreeParentDepthCheck := Historical.H10.buggy_not_safe
example : ¬ SessionTableHeaderMaskSafe Historical.H11.buggySessionTableHeaderMaskCheck := Historical.H11.buggy_not_safe
example : ¬ ZipfileInflateLenSafe Historical.H12.buggyZipfileInflateLen := Historical.H12.buggy_not_safe

/-! ### Part 4: Kernel Axiom Ceiling Pins (`39` pins, `<= {propext}`) -/

/-- info: 'SQLiteCodeCert.Proofs.Slot1Core.slot1_all_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot1Core.slot1_all_safe

/-- info: 'SQLiteCodeCert.Proofs.Slot2Fts5.slot2_all_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot2Fts5.slot2_all_safe

/-- info: 'SQLiteCodeCert.Proofs.Slot3ExtLayout.slot3_all_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot3ExtLayout.slot3_all_safe

/-- info: 'SQLiteCodeCert.Proofs.Compositional.allTwelveSQLiteInvariants_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Compositional.allTwelveSQLiteInvariants_sound

/-- info: 'SQLiteCodeCert.BugInjection.allTwelveHistoricalBugsDisproved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.BugInjection.allTwelveHistoricalBugsDisproved

/-- info: 'SQLiteCodeCert.Proofs.Slot1Core.lookasideClampSz_alignPad_eq' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot1Core.lookasideClampSz_alignPad_eq

/-- info: 'SQLiteCodeCert.Proofs.Slot1Core.lookasideClampSz_alignPadFits' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot1Core.lookasideClampSz_alignPadFits

/-- info: 'SQLiteCodeCert.Proofs.Slot1Core.lookaside_adjacent_slots_disjoint' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot1Core.lookaside_adjacent_slots_disjoint

/-- info: 'SQLiteCodeCert.Proofs.Slot1Core.lookasideTotalBytes_le_max' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot1Core.lookasideTotalBytes_le_max

/-- info: 'SQLiteCodeCert.Proofs.Slot2Fts5.fts5NearPoslistBuf_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot2Fts5.fts5NearPoslistBuf_sound

/-- info: 'SQLiteCodeCert.Proofs.Slot3ExtLayout.rtreeWalk_bounded' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot3ExtLayout.rtreeWalk_bounded

/-- info: 'SQLiteCodeCert.Proofs.Slot3ExtLayout.sessionPkFlagsMatch_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot3ExtLayout.sessionPkFlagsMatch_sound

/-- info: 'SQLiteCodeCert.Proofs.Slot3ExtLayout.sessionMask_azCol_disjoint' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot3ExtLayout.sessionMask_azCol_disjoint

/-- info: 'SQLiteCodeCert.Proofs.Compositional.twelveCveBoundaryZip_exact' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Compositional.twelveCveBoundaryZip_exact

/-- info: 'SQLiteCodeCert.Proofs.Compositional.threeSlotAlignedRegions_disjoint' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Compositional.threeSlotAlignedRegions_disjoint

/-- info: 'SQLiteCodeCert.Proofs.Slot1Core.lookasideConfig_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot1Core.lookasideConfig_safe

/-- info: 'SQLiteCodeCert.Proofs.Slot1Core.concatWsLen_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot1Core.concatWsLen_safe

/-- info: 'SQLiteCodeCert.Proofs.Slot1Core.aggTermLimit_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot1Core.aggTermLimit_safe

/-- info: 'SQLiteCodeCert.Proofs.Slot1Core.printfEscapeLen_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot1Core.printfEscapeLen_safe

/-- info: 'SQLiteCodeCert.Proofs.Slot2Fts5.fts5AuxCursor_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot2Fts5.fts5AuxCursor_safe

/-- info: 'SQLiteCodeCert.Proofs.Slot2Fts5.fts5LeafPgszPad_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot2Fts5.fts5LeafPgszPad_safe

/-- info: 'SQLiteCodeCert.Proofs.Slot2Fts5.fts5PoslistNext_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot2Fts5.fts5PoslistNext_safe

/-- info: 'SQLiteCodeCert.Proofs.Slot2Fts5.fts5SecureDeleteFooter_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot2Fts5.fts5SecureDeleteFooter_safe

/-- info: 'SQLiteCodeCert.Proofs.Slot3ExtLayout.rtreeNodeWrite_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot3ExtLayout.rtreeNodeWrite_safe

/-- info: 'SQLiteCodeCert.Proofs.Slot3ExtLayout.rtreeParentDepth_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot3ExtLayout.rtreeParentDepth_safe

/-- info: 'SQLiteCodeCert.Proofs.Slot3ExtLayout.sessionTableHeaderMask_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot3ExtLayout.sessionTableHeaderMask_safe

/-- info: 'SQLiteCodeCert.Proofs.Slot3ExtLayout.zipfileInflateLen_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.Proofs.Slot3ExtLayout.zipfileInflateLen_safe

/-- info: 'SQLiteCodeCert.BugInjection.Historical.H01.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.BugInjection.Historical.H01.buggy_not_safe

/-- info: 'SQLiteCodeCert.BugInjection.Historical.H02.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.BugInjection.Historical.H02.buggy_not_safe

/-- info: 'SQLiteCodeCert.BugInjection.Historical.H03.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.BugInjection.Historical.H03.buggy_not_safe

/-- info: 'SQLiteCodeCert.BugInjection.Historical.H04.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.BugInjection.Historical.H04.buggy_not_safe

/-- info: 'SQLiteCodeCert.BugInjection.Historical.H05.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.BugInjection.Historical.H05.buggy_not_safe

/-- info: 'SQLiteCodeCert.BugInjection.Historical.H06.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.BugInjection.Historical.H06.buggy_not_safe

/-- info: 'SQLiteCodeCert.BugInjection.Historical.H07.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.BugInjection.Historical.H07.buggy_not_safe

/-- info: 'SQLiteCodeCert.BugInjection.Historical.H08.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.BugInjection.Historical.H08.buggy_not_safe

/-- info: 'SQLiteCodeCert.BugInjection.Historical.H09.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.BugInjection.Historical.H09.buggy_not_safe

/-- info: 'SQLiteCodeCert.BugInjection.Historical.H10.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.BugInjection.Historical.H10.buggy_not_safe

/-- info: 'SQLiteCodeCert.BugInjection.Historical.H11.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.BugInjection.Historical.H11.buggy_not_safe

/-- info: 'SQLiteCodeCert.BugInjection.Historical.H12.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms SQLiteCodeCert.BugInjection.Historical.H12.buggy_not_safe

