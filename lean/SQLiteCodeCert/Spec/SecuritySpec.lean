/-
  SQLiteCodeCert.Spec.SecuritySpec — Tier-1 Declarative Security Specification
  Target: sqlite/sqlite commit `b44d57ea37f05198c04fd7edf3cabaebe6cb91b4` (post-`version-3.55.0`)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 imports, anti-tautology, strictly <= 5% project LOC).
-/

namespace SQLiteCodeCert.Spec

/-- Cumulative sum of a list of natural-number varint deltas (0 imports). -/
def deltaSum : List Nat → Nat
  | [] => 0
  | x :: xs => x + deltaSum xs

/-- H01 (`CVE-2025-29088`, `src/main.c`): `setupLookaside` activates lookaside iff
    slot size (rounded down to 8 bytes) exceeds pointer size (`8` B on LP64) and count >= 1,
    clamping slot size to `<= 65528` (`u16`) and total bytes to `<= 0x7fff0000`. -/
def LookasideConfigSafe (fn : Nat → Nat → Bool → Bool → Bool) : Prop :=
  ∀ sz cnt szNeg cntNeg,
    ((szNeg = true ∨ cntNeg = true ∨ (sz / 8) * 8 ≤ 8 ∨ cnt = 0) → fn sz cnt szNeg cntNeg = false) ∧
    (szNeg = false → cntNeg = false → 16 ≤ (sz / 8) * 8 → 1 ≤ cnt → fn sz cnt false false = true)

/-- H02 (`CVE-2025-3277`, `src/func.c`): `concatFuncCore` (`concat_ws`) computes exact 64-bit
    total byte length without 32-bit signed overflow on `(nNotNull - 1) * nSep`. -/
def ConcatWsLenSafe (fn : Nat → Nat → Nat → Nat → Bool) : Prop :=
  ∀ nNotNull nSep argLen maxLen,
    (nNotNull ≤ 1 → nNotNull * argLen ≤ maxLen → fn nNotNull nSep argLen maxLen = true) ∧
    (nNotNull ≤ 1 → maxLen < nNotNull * argLen → fn nNotNull nSep argLen maxLen = false) ∧
    (2 ≤ nNotNull → nNotNull * argLen + (nNotNull - 1) * nSep ≤ maxLen → fn nNotNull nSep argLen maxLen = true) ∧
    (2 ≤ nNotNull → maxLen < nNotNull * argLen + (nNotNull - 1) * nSep → fn nNotNull nSep argLen maxLen = false)

/-- H03 (`CVE-2025-6965`, `src/expr.c`, `src/sqliteInt.h`): `findOrCreateAggInfoColumn` /
    `analyzeAggregate` rejects aggregate term counts exceeding `mxTerm + 1` or `SMXV(i16)` (`32767`). -/
def AggTermLimitSafe (fn : Nat → Nat → Bool) : Prop :=
  ∀ nAggTerms maxColLimit,
    ((maxColLimit + 1 < nAggTerms ∨ 32767 < nAggTerms) → fn nAggTerms maxColLimit = false) ∧
    (nAggTerms ≤ maxColLimit + 1 → nAggTerms ≤ 32767 → fn nAggTerms maxColLimit = true)

/-- H04 (`CVE-2022-35737`, `src/printf.c`): `sqlite3_str_vappendf` (`%q`/`%Q`/`%w`) tracks
    escaped output length `strLen + nQuotes + 3` in 64-bit arithmetic against `maxAlloc`. -/
def PrintfEscapeLenSafe (fn : Nat → Nat → Nat → Bool) : Prop :=
  ∀ strLen nQuotes maxAlloc,
    (maxAlloc < strLen + nQuotes + 3 → fn strLen nQuotes maxAlloc = false) ∧
    (strLen + nQuotes + 3 ≤ maxAlloc → fn strLen nQuotes maxAlloc = true)

/-- H05 (`CVE-2026-152923`, `ext/fts5/fts5_main.c`): `fts5ApiCallback` rejects NULL cursors,
    uninitialized (`0`) or `FTS5_PLAN_SPECIAL` (`2`) plans, and `FTS5CSR_EOF` cursors. -/
def Fts5AuxCursorSafe (fn : Bool → Nat → Bool → Bool) : Prop :=
  ∀ hasCursor planKind isEof,
    ((hasCursor = false ∨ planKind = 0 ∨ planKind = 2 ∨ isEof = true) → fn hasCursor planKind isEof = false) ∧
    (hasCursor = true → planKind ≠ 0 → planKind ≠ 2 → isEof = false → fn true planKind false = true)

/-- H06 (`CVE-2026-154739`, `ext/fts5/{fts5Int.h,fts5_config.c,fts5_expr.c,fts5_index.c}`):
    `pgsz` must lie in `[32, 65536]` and clamp to `<= 65535 - 20` so leaf + padding stays `<= 65535`. -/
def Fts5LeafPgszPadSafe (fn : Nat → Nat → Bool) : Prop :=
  ∀ reqPgsz leafExtra,
    ((reqPgsz < 32 ∨ 65536 < reqPgsz ∨ 20 < leafExtra) → fn reqPgsz leafExtra = false) ∧
    (32 ≤ reqPgsz → reqPgsz ≤ 65536 → leafExtra ≤ 20 → fn reqPgsz leafExtra = true)

/-- H07 (`CVE-2026-154740`, `ext/fts5/{fts5_buffer.c,fts5_index.c}`): `sqlite3Fts5PoslistNext64`
    rejects column-marker position entries with `posVal < 2` or cursor overrun `cursorAfterCol > poslistLen`. -/
def Fts5PoslistNextSafe (fn : Nat → Nat → Nat → Bool) : Prop :=
  ∀ poslistLen cursorAfterCol posVal,
    ((posVal < 2 ∨ poslistLen < cursorAfterCol) → fn poslistLen cursorAfterCol posVal = false) ∧
    (2 ≤ posVal → cursorAfterCol ≤ poslistLen → fn poslistLen cursorAfterCol posVal = true)

/-- H08 (`CVE-2026-119374`, `ext/fts5/fts5_index.c`): `fts5DoSecureDelete` aborts with corruption
    when cumulative footer key offsets exceed initial page length `nPg`. -/
def Fts5SecureDeleteFooterSafe (fn : Nat → List Nat → Bool) : Prop :=
  ∀ nPg deltas,
    (nPg < deltaSum deltas → fn nPg deltas = false) ∧
    (deltaSum deltas ≤ nPg → fn nPg deltas = true)

/-- H09 (`CVE-2026-119378`, `ext/rtree/rtree.c`): `nodeWrite` refuses to hash-insert a newly
    written node when `sqlite3_last_insert_rowid()` returns `0` (`SQLITE_CORRUPT_VTAB`). -/
def RtreeNodeWriteSafe (fn : Nat → Nat → Bool) : Prop :=
  ∀ priorNodeId lastInsertRowid,
    (priorNodeId = 0 → lastInsertRowid = 0 → fn 0 0 = false) ∧
    (priorNodeId = 0 → 0 < lastInsertRowid → fn 0 lastInsertRowid = true) ∧
    (0 < priorNodeId → fn priorNodeId lastInsertRowid = true)

/-- H10 (`CVE-2026-156328`, `ext/rtree/rtree.c`): `fixLeafParent` rejects loops and parent chains
    whose node count exceeds `pRtree->iDepth`. -/
def RtreeParentDepthSafe (fn : Nat → Nat → Bool → Bool) : Prop :=
  ∀ treeDepth chainLen hasLoop,
    ((hasLoop = true ∨ treeDepth < chainLen) → fn treeDepth chainLen hasLoop = false) ∧
    (hasLoop = false → chainLen ≤ treeDepth → fn treeDepth chainLen false = true)

/-- H11 (`CVE-2026-119379`, `ext/session/sqlite3session.c`): `sessionChangesetApply` re-checks
    table schema column count on every `bNew` header, including repeated same-table headers. -/
def SessionTableHeaderMaskSafe (fn : Nat → Nat → Bool → Bool) : Prop :=
  ∀ tableNCols hdr2Cols repeatedSameName,
    ((tableNCols = 0 ∨ hdr2Cols ≠ tableNCols) → fn tableNCols hdr2Cols repeatedSameName = false) ∧
    (0 < tableNCols → fn tableNCols tableNCols repeatedSameName = true)

/-- H12 (`CVE-2025-70873`, `ext/misc/zipfile.c`): `zipfileInflate` returns exact `str.total_out`
    (`some actualOut`) on valid inflate `<= declaredOut`, never exposing `declaredOut - actualOut`
    uninitialized heap bytes. -/
def ZipfileInflateLenSafe (fn : Nat → Nat → Bool → Option Nat) : Prop :=
  ∀ declaredOut actualOut validDeflate,
    ((validDeflate = false ∨ declaredOut < actualOut) → fn declaredOut actualOut validDeflate = none) ∧
    (validDeflate = true → actualOut ≤ declaredOut → fn declaredOut actualOut true = some actualOut)

/-- Aggregate Tier-1 conjunction across all 12 `sqlite/sqlite` CVEs (`H01..H12`). -/
def AllTwelveSQLiteInvariantsHold
    (f01 : Nat → Nat → Bool → Bool → Bool) (f02 : Nat → Nat → Nat → Nat → Bool)
    (f03 : Nat → Nat → Bool) (f04 : Nat → Nat → Nat → Bool)
    (f05 : Bool → Nat → Bool → Bool) (f06 : Nat → Nat → Bool)
    (f07 : Nat → Nat → Nat → Bool) (f08 : Nat → List Nat → Bool)
    (f09 : Nat → Nat → Bool) (f10 : Nat → Nat → Bool → Bool)
    (f11 : Nat → Nat → Bool → Bool) (f12 : Nat → Nat → Bool → Option Nat) : Prop :=
  LookasideConfigSafe f01 ∧ ConcatWsLenSafe f02 ∧ AggTermLimitSafe f03 ∧
  PrintfEscapeLenSafe f04 ∧ Fts5AuxCursorSafe f05 ∧ Fts5LeafPgszPadSafe f06 ∧
  Fts5PoslistNextSafe f07 ∧ Fts5SecureDeleteFooterSafe f08 ∧ RtreeNodeWriteSafe f09 ∧
  RtreeParentDepthSafe f10 ∧ SessionTableHeaderMaskSafe f11 ∧ ZipfileInflateLenSafe f12

end SQLiteCodeCert.Spec
