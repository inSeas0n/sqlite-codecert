/-
  SQLiteCodeCert.Spec.Slot3ExtLayout — Tier-2 Executable Models & Golden Vectors for Slot 3 (`H09`–`H12`)
  Upstream anchors (`sqlite/sqlite@b44d57ea37f05198c04fd7edf3cabaebe6cb91b4`):
    - H09: `ext/rtree/rtree.c` (`nodeWrite`, `CVE-2026-119378`)
    - H10: `ext/rtree/rtree.c` (`fixLeafParent`, `CVE-2026-156328`) — consumes `ConstellationCore.Protocol`
    - H11: `ext/session/sqlite3session.c` (`sessionChangesetApply`, `CVE-2026-119379`) — consumes `MemLayout` & `CertComb.checkAllZip`
    - H12: `ext/misc/zipfile.c` (`zipfileInflate`, `CVE-2025-70873`) — consumes `ByteSec`
-/
import Vendor.ConstellationCoreSingle
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.Spec.VectorSchema

namespace SQLiteCodeCert.Spec.Slot3ExtLayout

open ConstellationCore.ByteSec
open ConstellationCore.CertComb
open ConstellationCore.MemLayout
open ConstellationCore.Protocol
open SQLiteCodeCert.Spec
open SQLiteCodeCert.Spec.VectorSchema

/-! ### H09: `nodeWrite` (`ext/rtree/rtree.c`, `CVE-2026-119378`) -/

/-- Patched `nodeWrite` hash-insert safety guard (`ext/rtree/rtree.c:918-931`). -/
def rtreeNodeWriteCheck (priorNodeId lastInsertRowid : Nat) : Bool :=
  if decide (priorNodeId = 0) then decide (0 < lastInsertRowid)
  else true

/-! ### H10: `fixLeafParent` (`ext/rtree/rtree.c`, `CVE-2026-156328`) -/

/-- Patched parent-chain depth bound check (`ext/rtree/rtree.c:2783-2785`). -/
def rtreeParentDepthCheck (treeDepth chainLen : Nat) (hasLoop : Bool) : Bool :=
  if hasLoop then false
  else decide (chainLen ≤ treeDepth)

/-- Operational `TransSys` modeling `fixLeafParent` parent-chain traversal (`ConstellationCore.Protocol`). -/
structure RtreeWalkState where
  chainLen : Nat
  deriving DecidableEq, Repr

def rtreeWalkSys (treeDepth : Nat) : TransSys RtreeWalkState where
  init s := s.chainLen = 0
  step s s' := s.chainLen ≤ treeDepth ∧ s'.chainLen = s.chainLen + 1

/-! ### H11: `sessionChangesetApply` (`ext/session/sqlite3session.c`, `CVE-2026-119379`) -/

/-- Patched `bNew` table-header column-count match (`ext/session/sqlite3session.c:5618-5625`). -/
def sessionTableHeaderMaskCheck (tableNCols hdr2Cols : Nat) (_repeatedSameName : Bool) : Bool :=
  decide (0 < tableNCols) && decide (hdr2Cols = tableNCols)

/-- Primary-key flag agreement across schema vs changeset header via `CertComb.checkAllZip`. -/
def sessionPkFlagsMatch (schemaPks hdrPks : List Bool) : Bool :=
  checkAllZip (fun a b => decide (a = b)) schemaPks hdrPks

/-- 8-byte aligned `aUpdateMask` + `azCol` contiguous arena layout via `MemLayout.alignPad`. -/
def sessionMaskAlignedBytes (nCol : Nat) : Nat :=
  alignPad nCol 8

/-! ### H12: `zipfileInflate` (`ext/misc/zipfile.c`, `CVE-2025-70873`) -/

/-- Patched `zipfileInflate` returning exact `str.total_out` (`ext/misc/zipfile.c:1048`). -/
def zipfileInflateLen (declaredOut actualOut : Nat) (validDeflate : Bool) : Option Nat :=
  if validDeflate && sliceInBounds 0 actualOut declaredOut then some actualOut
  else none

/-! ### Golden Vectors for Slot 3 (`50` vectors: `12` H09 + `12` H10 + `14` H11 + `12` H12) -/

private def mkH09Vec (id label : String) (priorNodeId lastInsertRowid : Nat) : GoldenVector :=
  let ok := rtreeNodeWriteCheck priorNodeId lastInsertRowid
  { id := id, bugId := "H09", cve := "CVE-2026-119378", slot := "Slot3ExtLayout", label := label,
    expectedBit := bitOf ok,
    inputsJson :=
      "{\"last_insert_rowid\": " ++ toString lastInsertRowid ++
      ", \"prior_node_id\": " ++ toString priorNodeId ++ "}" }

private def mkH10Vec (id label : String) (treeDepth chainLen : Nat) (hasLoop : Bool) : GoldenVector :=
  let ok := rtreeParentDepthCheck treeDepth chainLen hasLoop
  { id := id, bugId := "H10", cve := "CVE-2026-156328", slot := "Slot3ExtLayout", label := label,
    expectedBit := bitOf ok,
    inputsJson :=
      "{\"chain_len\": " ++ toString chainLen ++
      ", \"has_loop\": " ++ boolJson hasLoop ++
      ", \"tree_depth\": " ++ toString treeDepth ++ "}" }

private def mkH11Vec (id label : String) (tableNCols hdr2Cols : Nat) (repeatedSameName : Bool) : GoldenVector :=
  let ok := sessionTableHeaderMaskCheck tableNCols hdr2Cols repeatedSameName
  { id := id, bugId := "H11", cve := "CVE-2026-119379", slot := "Slot3ExtLayout", label := label,
    expectedBit := bitOf ok,
    inputsJson :=
      "{\"hdr2_cols\": " ++ toString hdr2Cols ++
      ", \"repeated_same_name\": " ++ boolJson repeatedSameName ++
      ", \"table_n_cols\": " ++ toString tableNCols ++ "}" }

private def mkH12Vec (id label : String) (declaredOut actualOut : Nat) (validDeflate : Bool) : GoldenVector :=
  let ok := match zipfileInflateLen declaredOut actualOut validDeflate with
    | some n => decide (n = actualOut)
    | none => false
  { id := id, bugId := "H12", cve := "CVE-2025-70873", slot := "Slot3ExtLayout", label := label,
    expectedBit := bitOf ok,
    inputsJson :=
      "{\"actual_out\": " ++ toString actualOut ++
      ", \"declared_out\": " ++ toString declaredOut ++
      ", \"valid_deflate\": " ++ boolJson validDeflate ++ "}" }

def goldenVectors : List GoldenVector := [
  -- H09 (12 vectors: 6 accept, 6 reject)
  mkH09Vec "H09-01" "new_node_rowid_2"             0  2,
  mkH09Vec "H09-02" "new_node_rowid_3"             0  3,
  mkH09Vec "H09-03" "new_node_rowid_10"            0 10,
  mkH09Vec "H09-04" "existing_root_update"         1  0,
  mkH09Vec "H09-05" "existing_leaf_update"         2  5,
  mkH09Vec "H09-06" "new_node_rowid_52"            0 52,
  mkH09Vec "H09-07" "reject_cve_2026_119378_a"     0  0,
  mkH09Vec "H09-08" "reject_cve_2026_119378_b"     0  0,
  mkH09Vec "H09-09" "reject_ignore_trigger_1"      0  0,
  mkH09Vec "H09-10" "reject_ignore_trigger_2"      0  0,
  mkH09Vec "H09-11" "reject_without_rowid_1"       0  0,
  mkH09Vec "H09-12" "reject_without_rowid_2"       0  0,
  -- H10 (12 vectors: 6 accept, 6 reject)
  mkH10Vec "H10-01" "depth0_root_leaf"             0   0 false,
  mkH10Vec "H10-02" "depth1_root_only"             1   0 false,
  mkH10Vec "H10-03" "depth1_valid_leaf"            1   1 false,
  mkH10Vec "H10-04" "depth2_valid_mid"             2   1 false,
  mkH10Vec "H10-05" "depth2_valid_leaf"            2   2 false,
  mkH10Vec "H10-06" "depth3_valid_leaf"            3   3 false,
  mkH10Vec "H10-07" "reject_depth0_chain1"         0   1 false,
  mkH10Vec "H10-08" "reject_depth0_chain5"         0   5 false,
  mkH10Vec "H10-09" "reject_depth0_chain20"        0  20 false,
  mkH10Vec "H10-10" "reject_cve_2026_156328"       0 100 false,
  mkH10Vec "H10-11" "reject_depth1_chain5"         1   5 false,
  mkH10Vec "H10-12" "reject_self_loop"             1   1 true,
  -- H11 (14 vectors: 7 accept, 7 reject)
  mkH11Vec "H11-01" "same_table_2cols_match"       2  2 true,
  mkH11Vec "H11-02" "same_table_3cols_match"       3  3 true,
  mkH11Vec "H11-03" "same_table_4cols_match"       4  4 true,
  mkH11Vec "H11-04" "diff_table_2cols_match"       2  2 false,
  mkH11Vec "H11-05" "diff_table_5cols_match"       5  5 false,
  mkH11Vec "H11-06" "same_table_8cols_match"       8  8 true,
  mkH11Vec "H11-07" "same_table_1col_match"        1  1 true,
  mkH11Vec "H11-08" "reject_cve_2026_119379_64"    2 64 true,
  mkH11Vec "H11-09" "reject_same_table_2_vs_16"    2 16 true,
  mkH11Vec "H11-10" "reject_same_table_2_vs_3"     2  3 true,
  mkH11Vec "H11-11" "reject_same_table_3_vs_1"     3  1 true,
  mkH11Vec "H11-12" "reject_same_table_4_vs_32"    4 32 true,
  mkH11Vec "H11-13" "reject_diff_table_2_vs_10"    2 10 false,
  mkH11Vec "H11-14" "reject_same_table_2_vs_128"   2 128 true,
  -- H12 (12 vectors: 6 accept, 6 reject)
  mkH12Vec "H12-01" "exact_match_5_5"              5  5 true,
  mkH12Vec "H12-02" "exact_match_32_32"           32 32 true,
  mkH12Vec "H12-03" "cve_2025_70873_64_5"         64  5 true,
  mkH12Vec "H12-04" "cve_2025_70873_256_12"      256 12 true,
  mkH12Vec "H12-05" "cve_2025_70873_1024_1"     1024  1 true,
  mkH12Vec "H12-06" "empty_exact_16_0"            16  0 true,
  mkH12Vec "H12-07" "reject_short_declared_4_10"   4 10 true,
  mkH12Vec "H12-08" "reject_short_declared_0_5"    0  5 true,
  mkH12Vec "H12-09" "reject_short_declared_8_32"   8 32 true,
  mkH12Vec "H12-10" "reject_corrupt_deflate_a"    64 10 false,
  mkH12Vec "H12-11" "reject_corrupt_deflate_b"    32  0 false,
  mkH12Vec "H12-12" "reject_corrupt_deflate_c"   128 64 false
]

end SQLiteCodeCert.Spec.Slot3ExtLayout
