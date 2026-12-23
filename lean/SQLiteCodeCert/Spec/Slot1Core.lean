/-
  SQLiteCodeCert.Spec.Slot1Core — Tier-2 Executable Models & Golden Vectors for Slot 1 (`H01`–`H04`)
  Upstream anchors (`sqlite/sqlite@b44d57ea37f05198c04fd7edf3cabaebe6cb91b4`):
    - H01: `src/main.c` (`setupLookaside`, `CVE-2025-29088`) — consumes `ConstellationCore.MemLayout`
    - H02: `src/func.c` (`concatFuncCore`, `CVE-2025-3277`) — consumes `ConstellationCore.ByteSec`
    - H03: `src/expr.c`, `src/sqliteInt.h` (`findOrCreateAggInfoColumn`, `analyzeAggregate`, `CVE-2025-6965`)
    - H04: `src/printf.c` (`sqlite3_str_vappendf`, `CVE-2022-35737`) — consumes `ConstellationCore.ByteSec`
-/
import Vendor.ConstellationCoreSingle
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.Spec.VectorSchema

namespace SQLiteCodeCert.Spec.Slot1Core

open ConstellationCore.ByteSec
open ConstellationCore.MemLayout
open SQLiteCodeCert.Spec
open SQLiteCodeCert.Spec.VectorSchema

/-! ### H01: `setupLookaside` (`src/main.c`, `CVE-2025-29088`) -/

def lookasideMaxSlot : Nat := 65528
def lookasideMaxTotal : Nat := 0x7fff0000
def lookasideSmallSz : Nat := 128

/-- Clamped 8-byte aligned lookaside slot size (`src/main.c:814-816`). -/
def lookasideClampSz (sz : Nat) (szNeg : Bool) : Nat :=
  if szNeg then 0
  else if decide ((sz / 8) * 8 ≤ 8) then 0
  else if decide (lookasideMaxSlot < (sz / 8) * 8) then lookasideMaxSlot
  else (sz / 8) * 8

/-- Clamped lookaside slot count bounded by `0x7fff0000 / sz` (`src/main.c:819-820`). -/
def lookasideClampCnt (szClamped cnt : Nat) (cntNeg : Bool) : Nat :=
  if cntNeg || decide (cnt < 1) || decide (szClamped = 0) then 0
  else if decide (lookasideMaxTotal / szClamped < cnt) then lookasideMaxTotal / szClamped
  else cnt

/-- Total clamped lookaside allocation (`src/main.c:821`). -/
def lookasideTotalBytes (sz cnt : Nat) (szNeg cntNeg : Bool) : Nat :=
  lookasideClampSz sz szNeg * lookasideClampCnt (lookasideClampSz sz szNeg) cnt cntNeg

/-- Patched `setupLookaside` activation & MemLayout-safe clamp predicate (`H01`). -/
def lookasideConfigCheck (sz cnt : Nat) (szNeg cntNeg : Bool) : Bool :=
  decide (0 < lookasideClampSz sz szNeg) &&
  decide (0 < lookasideClampCnt (lookasideClampSz sz szNeg) cnt cntNeg) &&
  mulFitsBound (lookasideClampCnt (lookasideClampSz sz szNeg) cnt cntNeg)
    (lookasideClampSz sz szNeg) lookasideMaxTotal

/-- Two-size lookaside big-slot count (`src/main.c:834-844`). -/
def lookasideBigCount (szClamped szAlloc : Nat) : Nat :=
  if decide (3 * lookasideSmallSz ≤ szClamped) then szAlloc / (3 * lookasideSmallSz + szClamped)
  else if decide (2 * lookasideSmallSz ≤ szClamped) then szAlloc / (lookasideSmallSz + szClamped)
  else if decide (0 < szClamped) then szAlloc / szClamped
  else 0

/-- Two-size lookaside small-slot count using 64-bit subtraction (`src/main.c:836,839`). -/
def lookasideSmallCount (szClamped szAlloc : Nat) : Nat :=
  let nBig := lookasideBigCount szClamped szAlloc
  if decide (2 * lookasideSmallSz ≤ szClamped) then (szAlloc - szClamped * nBig) / lookasideSmallSz
  else 0

/-! ### H02: `concatFuncCore` (`src/func.c`, `CVE-2025-3277`) -/

/-- Exact 64-bit `concat_ws()` output byte length (`src/func.c:1744-1748`). -/
def concatWsTotalLen (nNotNull nSep argLen : Nat) : Nat :=
  if decide (1 < nNotNull) then nNotNull * argLen + (nNotNull - 1) * nSep
  else nNotNull * argLen

/-- Patched `concatFuncCore` length-limit gate (`src/func.c:1752`). -/
def concatWsLenCheck (nNotNull nSep argLen maxLen : Nat) : Bool :=
  if decide (1 < nNotNull) then
    sliceInBounds (nNotNull * argLen) ((nNotNull - 1) * nSep) maxLen
  else
    decide (nNotNull * argLen ≤ maxLen)

/-! ### H03: `findOrCreateAggInfoColumn` / `analyzeAggregate` (`src/expr.c`, `src/sqliteInt.h`, `CVE-2025-6965`) -/

def i16MaxVal : Nat := 32767

/-- Patched aggregate-term count limit (`src/expr.c:7905,8063`). -/
def aggTermLimitCheck (nAggTerms maxColLimit : Nat) : Bool :=
  decide (nAggTerms ≤ maxColLimit + 1) && decide (nAggTerms ≤ i16MaxVal)

/-! ### H04: `sqlite3_str_vappendf` (`src/printf.c`, `CVE-2022-35737`) -/

/-- Patched `%q`/`%Q`/`%w` escaped buffer length check (`src/printf.c:991,1049-1052`). -/
def printfEscapeLenCheck (strLen nQuotes maxAlloc : Nat) : Bool :=
  sliceInBounds (strLen + nQuotes) 3 maxAlloc

/-! ### Golden Vectors for Slot 1 (`52` vectors: `14` H01 + `12` H02 + `14` H03 + `12` H04) -/

private def mkH01Vec (id label : String) (sz cnt : Nat) (szNeg cntNeg : Bool) : GoldenVector :=
  let ok := lookasideConfigCheck sz cnt szNeg cntNeg
  { id := id, bugId := "H01", cve := "CVE-2025-29088", slot := "Slot1Core", label := label,
    expectedBit := bitOf ok,
    inputsJson :=
      "{\"cnt\": " ++ toString cnt ++
      ", \"cnt_neg\": " ++ boolJson cntNeg ++
      ", \"sz\": " ++ toString sz ++
      ", \"sz_neg\": " ++ boolJson szNeg ++ "}" }

private def mkH02Vec (id label : String) (nNotNull nSep argLen maxLen : Nat) : GoldenVector :=
  let ok := concatWsLenCheck nNotNull nSep argLen maxLen
  { id := id, bugId := "H02", cve := "CVE-2025-3277", slot := "Slot1Core", label := label,
    expectedBit := bitOf ok,
    inputsJson :=
      "{\"arg_len\": " ++ toString argLen ++
      ", \"max_len\": " ++ toString maxLen ++
      ", \"n_not_null\": " ++ toString nNotNull ++
      ", \"n_sep\": " ++ toString nSep ++ "}" }

private def mkH03Vec (id label : String) (nAggTerms maxColLimit : Nat) : GoldenVector :=
  let ok := aggTermLimitCheck nAggTerms maxColLimit
  { id := id, bugId := "H03", cve := "CVE-2025-6965", slot := "Slot1Core", label := label,
    expectedBit := bitOf ok,
    inputsJson :=
      "{\"max_col_limit\": " ++ toString maxColLimit ++
      ", \"n_agg_terms\": " ++ toString nAggTerms ++ "}" }

private def mkH04Vec (id label : String) (strLen nQuotes maxAlloc : Nat) : GoldenVector :=
  let ok := printfEscapeLenCheck strLen nQuotes maxAlloc
  { id := id, bugId := "H04", cve := "CVE-2022-35737", slot := "Slot1Core", label := label,
    expectedBit := bitOf ok,
    inputsJson :=
      "{\"max_alloc\": " ++ toString maxAlloc ++
      ", \"n_quotes\": " ++ toString nQuotes ++
      ", \"str_len\": " ++ toString strLen ++ "}" }

def goldenVectors : List GoldenVector := [
  -- H01 (14 vectors: 7 accept, 7 reject)
  mkH01Vec "H01-01" "default_1200x100"           1200    100   false false,
  mkH01Vec "H01-02" "min_valid_16x4"               16      4   false false,
  mkH01Vec "H01-03" "rounddown8_23x8"              23      8   false false,
  mkH01Vec "H01-04" "small_two_size_256x16"       256     16   false false,
  mkH01Vec "H01-05" "max_u16_slot_65528x2"      65528      2   false false,
  mkH01Vec "H01-06" "clamp_oversize_sz_65536x2" 65536      2   false false,
  mkH01Vec "H01-07" "clamp_cve_2025_29088"    1048576   2049   false false,
  mkH01Vec "H01-08" "reject_sz_zero"                0     10   false false,
  mkH01Vec "H01-09" "reject_sz_8_ptr_size"          8     10   false false,
  mkH01Vec "H01-10" "reject_sz_15_rounds_to_8"     15     10   false false,
  mkH01Vec "H01-11" "reject_cnt_zero"             128      0   false false,
  mkH01Vec "H01-12" "reject_sz_negative"          128     10   true  false,
  mkH01Vec "H01-13" "reject_cnt_negative"         128     10   false true,
  mkH01Vec "H01-14" "reject_both_negative"         64      4   true  true,
  -- H02 (12 vectors: 6 accept, 6 reject)
  mkH02Vec "H02-01" "zero_non_null_empty"           0     10   1  64,
  mkH02Vec "H02-02" "single_arg_no_sep"             1     50   5  64,
  mkH02Vec "H02-03" "two_args_fit"                  2      4   3  64,
  mkH02Vec "H02-04" "exact_limit_64"                5     10   4  60,
  mkH02Vec "H02-05" "empty_sep_many_args"           8      0   4  64,
  mkH02Vec "H02-06" "medium_fit_200"                4     40  10 200,
  mkH02Vec "H02-07" "exceed_by_one"                 5     10   4  59,
  mkH02Vec "H02-08" "two_args_large_sep_exceed"     2     60   5  64,
  mkH02Vec "H02-09" "single_arg_exceeds_max"        1      1  70  64,
  mkH02Vec "H02-10" "many_args_exceed_100"         12     10   2 100,
  mkH02Vec "H02-11" "cve_2025_3277_32bit_wrap"     23 100000000 1 1000000000,
  mkH02Vec "H02-12" "cve_2025_3277_huge_sep"       25 100000000 1 1000000000,
  -- H03 (14 vectors: 7 accept, 7 reject)
  mkH03Vec "H03-01" "one_agg_limit_4"               1   4,
  mkH03Vec "H03-02" "four_aggs_limit_4"             4   4,
  mkH03Vec "H03-03" "boundary_mx_plus_1_limit_4"    5   4,
  mkH03Vec "H03-04" "six_aggs_limit_8"              6   8,
  mkH03Vec "H03-05" "boundary_mx_plus_1_limit_8"    9   8,
  mkH03Vec "H03-06" "boundary_mx_plus_1_limit_16"  17  16,
  mkH03Vec "H03-07" "twenty_aggs_limit_32"         20  32,
  mkH03Vec "H03-08" "exceed_limit_4_by_1"           6   4,
  mkH03Vec "H03-09" "exceed_limit_4_by_4"           9   4,
  mkH03Vec "H03-10" "exceed_limit_8_by_1"          10   8,
  mkH03Vec "H03-11" "exceed_limit_8_by_5"          14   8,
  mkH03Vec "H03-12" "exceed_limit_16_by_1"         18  16,
  mkH03Vec "H03-13" "exceed_limit_16_by_8"         25  16,
  mkH03Vec "H03-14" "exceed_limit_32_by_1"         34  32,
  -- H04 (12 vectors: 6 accept, 6 reject)
  mkH04Vec "H04-01" "empty_str_fit"                 0    0  100,
  mkH04Vec "H04-02" "short_no_quotes"              20    0  100,
  mkH04Vec "H04-03" "short_with_quotes"            20   10  100,
  mkH04Vec "H04-04" "all_quotes_fit_100"           48   48  100,
  mkH04Vec "H04-05" "exact_tempbuf_boundary_100"   67   30  100,
  mkH04Vec "H04-06" "medium_fit_512"              250  200  512,
  mkH04Vec "H04-07" "exceed_100_by_1"              68   30  100,
  mkH04Vec "H04-08" "all_quotes_exceed_100"        50   50  100,
  mkH04Vec "H04-09" "plain_exceed_100"            100    0  100,
  mkH04Vec "H04-10" "medium_exceed_200"           150   60  200,
  mkH04Vec "H04-11" "cve_2022_35737_i32_wrap" 1074000000 1074000000 1000000000,
  mkH04Vec "H04-12" "cve_2022_35737_gt_1gib"  1075000000 1075000000 1000000000
]

end SQLiteCodeCert.Spec.Slot1Core
