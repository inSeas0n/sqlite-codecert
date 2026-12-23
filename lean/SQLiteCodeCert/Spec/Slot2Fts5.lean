/-
  SQLiteCodeCert.Spec.Slot2Fts5 — Tier-2 Executable Models & Golden Vectors for Slot 2 (`H05`–`H08`)
  Upstream anchors (`sqlite/sqlite@b44d57ea37f05198c04fd7edf3cabaebe6cb91b4`):
    - H05: `ext/fts5/fts5_main.c` (`fts5ApiCallback`, `CVE-2026-152923`)
    - H06: `ext/fts5/{fts5Int.h,fts5_config.c,fts5_expr.c,fts5_index.c}` (`CVE-2026-154739`) — consumes `MemLayout` & `ByteSec`
    - H07: `ext/fts5/{fts5_buffer.c,fts5_index.c}` (`sqlite3Fts5PoslistNext64`, `CVE-2026-154740`)
    - H08: `ext/fts5/fts5_index.c` (`fts5DoSecureDelete`, `CVE-2026-119374`) — consumes `ByteSec`
-/
import Vendor.ConstellationCoreSingle
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.Spec.VectorSchema

namespace SQLiteCodeCert.Spec.Slot2Fts5

open ConstellationCore.ByteSec
open ConstellationCore.MemLayout
open SQLiteCodeCert.Spec
open SQLiteCodeCert.Spec.VectorSchema

/-! ### H05: `fts5ApiCallback` (`ext/fts5/fts5_main.c`, `CVE-2026-152923`) -/

/-- Patched FTS5 auxiliary-function cursor guard (`ext/fts5/fts5_main.c:3036-3041`). -/
def fts5AuxCursorCheck (hasCursor : Bool) (planKind : Nat) (isEof : Bool) : Bool :=
  if hasCursor then
    if isEof then false
    else if decide (planKind = 0) then false
    else if decide (planKind = 2) then false
    else true
  else
    false

/-! ### H06: FTS5 `pgsz` 16-bit Leaf Cap & `NEAR` Zero-Padding (`CVE-2026-154739`) -/

def fts5MinPgsz : Nat := 32
def fts5MaxPgszReq : Nat := 65536
def fts5DataZeroPadding : Nat := 8
def fts5DataPadding : Nat := 20
def fts5MaxU16 : Nat := 65535

/-- Clamped effective FTS5 leaf page size (`ext/fts5/fts5_config.c:959`). -/
def fts5EffectivePgsz (reqPgsz : Nat) : Nat :=
  let cap := fts5MaxU16 - fts5DataPadding
  if decide (cap < reqPgsz) then cap else reqPgsz

/-- Patched FTS5 `pgsz` & leaf-padding acceptance check (`H06`). -/
def fts5LeafPgszPadCheck (reqPgsz leafExtra : Nat) : Bool :=
  decide (fts5MinPgsz ≤ reqPgsz) &&
  decide (reqPgsz ≤ fts5MaxPgszReq) &&
  decide (leafExtra ≤ fts5DataPadding) &&
  sliceInBounds (fts5EffectivePgsz reqPgsz) leafExtra fts5MaxU16

/-- 8-byte aligned `NEAR` poslist allocation with `FTS5_DATA_ZERO_PADDING` (`ext/fts5/fts5_expr.c:942`). -/
def fts5NearPoslistBufFits (nData cap : Nat) : Bool :=
  alignPadFits (nData + fts5DataZeroPadding) fts5DataZeroPadding cap

/-! ### H07: `sqlite3Fts5PoslistNext64` (`ext/fts5/fts5_buffer.c`, `CVE-2026-154740`) -/

/-- Patched column-marker position-list decoding guard (`ext/fts5/fts5_buffer.c:192`). -/
def fts5PoslistNextCheck (poslistLen cursorAfterCol posVal : Nat) : Bool :=
  decide (2 ≤ posVal) && decide (cursorAfterCol ≤ poslistLen)

/-! ### H08: `fts5DoSecureDelete` (`ext/fts5/fts5_index.c`, `CVE-2026-119374`) -/

/-- Iterative 64-bit cumulative footer offset check (`ext/fts5/fts5_index.c:5800-5806`). -/
def fts5FooterLoop (nPg acc : Nat) : List Nat → Bool
  | [] => sliceInBounds acc 0 nPg
  | d :: ds =>
    if decide (nPg < acc + d) then false
    else fts5FooterLoop nPg (acc + d) ds

/-- Patched `fts5DoSecureDelete` footer key-offset validator (`H08`). -/
def fts5SecureDeleteFooterCheck (nPg : Nat) (deltas : List Nat) : Bool :=
  fts5FooterLoop nPg 0 deltas

/-! ### Golden Vectors for Slot 2 (`50` vectors: `12` H05 + `14` H06 + `12` H07 + `12` H08) -/

private def mkH05Vec (id label : String) (hasCursor : Bool) (planKind : Nat) (isEof : Bool) : GoldenVector :=
  let ok := fts5AuxCursorCheck hasCursor planKind isEof
  { id := id, bugId := "H05", cve := "CVE-2026-152923", slot := "Slot2Fts5", label := label,
    expectedBit := bitOf ok,
    inputsJson :=
      "{\"has_cursor\": " ++ boolJson hasCursor ++
      ", \"is_eof\": " ++ boolJson isEof ++
      ", \"plan_kind\": " ++ toString planKind ++ "}" }

private def mkH06Vec (id label : String) (reqPgsz leafExtra : Nat) : GoldenVector :=
  let ok := fts5LeafPgszPadCheck reqPgsz leafExtra
  { id := id, bugId := "H06", cve := "CVE-2026-154739", slot := "Slot2Fts5", label := label,
    expectedBit := bitOf ok,
    inputsJson :=
      "{\"leaf_extra\": " ++ toString leafExtra ++
      ", \"req_pgsz\": " ++ toString reqPgsz ++ "}" }

private def mkH07Vec (id label : String) (poslistLen cursorAfterCol posVal : Nat) : GoldenVector :=
  let ok := fts5PoslistNextCheck poslistLen cursorAfterCol posVal
  { id := id, bugId := "H07", cve := "CVE-2026-154740", slot := "Slot2Fts5", label := label,
    expectedBit := bitOf ok,
    inputsJson :=
      "{\"cursor_after_col\": " ++ toString cursorAfterCol ++
      ", \"pos_val\": " ++ toString posVal ++
      ", \"poslist_len\": " ++ toString poslistLen ++ "}" }

private def mkH08Vec (id label : String) (nPg : Nat) (deltas : List Nat) : GoldenVector :=
  let ok := fts5SecureDeleteFooterCheck nPg deltas
  { id := id, bugId := "H08", cve := "CVE-2026-119374", slot := "Slot2Fts5", label := label,
    expectedBit := bitOf ok,
    inputsJson :=
      "{\"deltas\": " ++ natListJson deltas ++
      ", \"n_pg\": " ++ toString nPg ++ "}" }

def goldenVectors : List GoldenVector := [
  -- H05 (12 vectors: 6 accept, 6 reject)
  mkH05Vec "H05-01" "active_match_plan1"       true  1 false,
  mkH05Vec "H05-02" "active_scan_plan3"        true  3 false,
  mkH05Vec "H05-03" "active_rowid_plan4"       true  4 false,
  mkH05Vec "H05-04" "active_rank_limit1_plan5" true  5 false,
  mkH05Vec "H05-05" "active_multi_term_plan6"  true  6 false,
  mkH05Vec "H05-06" "active_prefix_plan7"      true  7 false,
  mkH05Vec "H05-07" "reject_null_cursor"       false 1 false,
  mkH05Vec "H05-08" "reject_null_eof"          false 1 true,
  mkH05Vec "H05-09" "reject_plan0_uninit"      true  0 false,
  mkH05Vec "H05-10" "reject_plan2_special"     true  2 false,
  mkH05Vec "H05-11" "reject_cve_2026_152923"   true  1 true,
  mkH05Vec "H05-12" "reject_eof_rank_cursor"   true  5 true,
  -- H06 (14 vectors: 8 accept, 6 reject)
  mkH06Vec "H06-01" "min_pgsz_32"                 32  0,
  mkH06Vec "H06-02" "default_pgsz_1000"         1000 14,
  mkH06Vec "H06-03" "pgsz_4096"                 4096 14,
  mkH06Vec "H06-04" "pgsz_65515_exact_cap"     65515 20,
  mkH06Vec "H06-05" "pgsz_65520_clamped"       65520 14,
  mkH06Vec "H06-06" "pgsz_65534_clamped"       65534 14,
  mkH06Vec "H06-07" "pgsz_65535_clamped"       65535 14,
  mkH06Vec "H06-08" "cve_2026_154739_65536"    65536 14,
  mkH06Vec "H06-09" "reject_pgsz_0"                0  0,
  mkH06Vec "H06-10" "reject_pgsz_16"              16  0,
  mkH06Vec "H06-11" "reject_pgsz_31"              31  0,
  mkH06Vec "H06-12" "reject_pgsz_65537"        65537  0,
  mkH06Vec "H06-13" "reject_pgsz_100000"      100000  0,
  mkH06Vec "H06-14" "reject_pgsz_131072"      131072  0,
  -- H07 (12 vectors: 6 accept, 6 reject)
  mkH07Vec "H07-01" "valid_col0_pos2_len3"        3 3  2,
  mkH07Vec "H07-02" "valid_col0_pos3_len3"        3 3  3,
  mkH07Vec "H07-03" "valid_col0_pos10_len4"       4 3 10,
  mkH07Vec "H07-04" "valid_col1_pos2_len5"        5 3  2,
  mkH07Vec "H07-05" "valid_col0_pos42_len6"       6 3 42,
  mkH07Vec "H07-06" "valid_col0_pos100_len4"      4 3 100,
  mkH07Vec "H07-07" "reject_posval_0"             3 3  0,
  mkH07Vec "H07-08" "reject_posval_1"             3 3  1,
  mkH07Vec "H07-09" "reject_bare_col_marker_1"    1 3  2,
  mkH07Vec "H07-10" "reject_bare_col_marker_2"    2 3  5,
  mkH07Vec "H07-11" "reject_cve_2026_154740"      1 3 89,
  mkH07Vec "H07-12" "reject_overrun_by_one"       4 5  2,
  -- H08 (12 vectors: 6 accept, 6 reject)
  mkH08Vec "H08-01" "valid_single_term"          64 [4],
  mkH08Vec "H08-02" "valid_two_terms"            64 [4, 10],
  mkH08Vec "H08-03" "valid_three_terms"         128 [4, 12, 16],
  mkH08Vec "H08-04" "valid_exact_boundary"       40 [4, 16, 20],
  mkH08Vec "H08-05" "valid_four_terms"          256 [4, 20, 30, 40],
  mkH08Vec "H08-06" "valid_empty_footer"         32 [],
  mkH08Vec "H08-07" "reject_exceed_by_1"         40 [4, 16, 21],
  mkH08Vec "H08-08" "reject_single_oversize"     64 [65],
  mkH08Vec "H08-09" "reject_second_oversize"     64 [4, 70],
  mkH08Vec "H08-10" "reject_multi_overflow"     128 [4, 50, 50, 50],
  mkH08Vec "H08-11" "reject_cve_2026_119374"    300 [4, 10, 4294967295],
  mkH08Vec "H08-12" "reject_two_huge_deltas"    512 [4, 2147483647, 2147483647]
]

end SQLiteCodeCert.Spec.Slot2Fts5
