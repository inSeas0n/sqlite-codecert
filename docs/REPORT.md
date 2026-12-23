# SQLiteCodeCert: Pure-Init Lean 4.37.0 & C11 ASan/UBSan Real-Code Formal Verification Suite for `sqlite/sqlite` (`post-version-3.55.0`)

**Author:** Jordan D. Endres (Independent Researcher, Madison, WI · ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X) · [`jordanendres.com`](https://jordanendres.com))  
**Date:** `2026-12-22` · **Version:** `1.0.0` · **Target:** `sqlite/sqlite` commit `b44d57ea37f05198c04fd7edf3cabaebe6cb91b4` (`post-version-3.55.0`, `2026-12-22T16:59:28Z`, Public Domain / blessing)  
**Audit Status:** **`CLEAR_PUBLIC_PATCHED_UPSTREAM`** (`auto_embargo_latched = false`, `zero_day_embargo_triggered = false`; `152/152` live ASan+UBSan parity, `12/12` isolated TempDir CVE-reintroduction kills; see [`SECURITY.md`](../SECURITY.md))

---

## Abstract

We present **SQLiteCodeCert**, a Pure-`Init` Lean `4.37.0` [1] real-code formal verification,
`BugInjection/` non-vacuity disproof, and live C11 AddressSanitizer [2] + UndefinedBehaviorSanitizer
differential verification campaign targeting **`sqlite/sqlite`** [3] pinned read-only at commit
**`b44d57ea37f05198c04fd7edf3cabaebe6cb91b4`** (`post-version-3.55.0`, `15` LF-normalized
SHA-256-locked runtime files in `artifacts/upstream_pin.json`). Serving as the **first downstream
consumer of `ConstellationCore v1.3.0` Pillar 8 (`MemLayout`) and `CertComb.checkAllZip`**, the
campaign formalizes twelve already-patched core C11 advisories (`H01`–`H12`) across three strictly
disjoint verification slots—Core SQL & Memory Allocator (`H01`–`H04`), FTS5 Full-Text Search Engine
(`H05`–`H08`), and R-Tree, Session & Zipfile Extensions (`H09`–`H12`)—alongside four strictly
disjoint Harbor benchmark seeds (`S1`–`S4`, `0` CVE overlap).

Across `51` positive Pure-`Init` Lean `4.37.0` modules under `lean/` (`50` project-owned + `1`
verbatim vendored `ConstellationCoreSingle.lean`, `161/161` Lake jobs, `0` Mathlib, `0 sorry`,
`0 native_decide`), `lean/VerifyAxioms.lean` audits **80** project-owned public theorems (**69**
zero-axiom `[]`, **11** `[propext]`, `0` `Classical.choice`, `0` `Quot.sound`) alongside **163**
vendored canon theorems (**243** public theorems total). In `lean/Challenge.lean`, **30** anonymous
`example` mirrors and **39** `#guard_msgs` axiom pins (`29 []`, `10 [propext]`) replay cleanly across
**5/5** independent Lean `4.37.0` kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`,
`leanchecker-paranoid`, `nanoda_bin`), while **12/12** lowercase negative controls
(`lean/neg/neg_01_*.lean`..`neg_12_*.lean`) are refuted by the kernel (`rc = 1`). Driving unmodified
`sqlite/sqlite@b44d57ea` compiled modularly under WSL2 `clang 18.1.3` (`-std=c11 -DNDEBUG -O1 -g -fsanitize=address,undefined`)
achieves **152/152** exact differential parity (`agreement_rate = 1.0`, `pearson_r = 1.0`, `77`
accept / `75` reject, `0` sanitizer errors, **`12/12` `pure_public_api`**), **12/12 `PASS_BUG_CAUGHT`**
in isolated `TemporaryDirectory()` CVE-reintroduction runs (`live_repo_unchanged = true`), and an
Anti-Goodhart Dual-TCB Tier-1 boundary of **1.1865%** (`67 / 5,647` project-owned code LOC
`<= 5.00%`, strictly excluding `2,920` LOC of vendored canon; `8,567` full-repo LOC, full-repo
ratio `0.7821%`).

---

## 1. Motivation & Verification Scope

SQLite [3] is the most widely deployed embedded C11 SQL database engine, spanning a custom
lookaside allocator, SQL scalar and string-formatting routines, an aggregate expression planner,
the FTS5 full-text inverted index, spatial R-Tree indexing [4], the Session changeset engine, and
DEFLATE/zlib-backed archive virtual tables (`zipfile`) [5, 6]. Because SQLite processes untrusted
SQL queries, crafted shadow-table blobs, and compressed archive records inside host process memory,
32-bit signed integer overflows, missing bounds checks, unguarded EOF cursor dereferences, schema
re-entrancy bugs, or unvalidated `inflate()` output lengths directly cause heap buffer overflows,
use-after-free faults, unbounded recursion, or uninitialized heap disclosure.

Dynamic sanitizers such as AddressSanitizer [2] detect concrete memory-safety violations on
exercised paths, whereas interactive theorem provers such as Lean 4 [1] certify universal bounds,
layout disjointness, and state-machine invariants across all inputs. **SQLiteCodeCert** unifies both
on pinned `sqlite/sqlite@b44d57ea` without modifying upstream C11 code:

1. **Two-Tier Pure-`Init` Lean `4.37.0` Proof Tower:** Separates a `67`-LOC human-auditable Tier-1
   specification (`SecuritySpec.lean`, `0` imports) from `444` LOC of line-anchored Tier-2 executable
   models and `1,256` LOC of disjoint soundness proofs and `BugInjection/` non-vacuity disproofs.
2. **Executable Differential Parity (`152` Golden Vectors, `12/12` Public API):** Evaluates all
   three disjoint slot models inside Lean `4.37.0` into `artifacts/golden_vectors.json` and drives
   unmodified modular `libsqlite3.a` (+ `zipfile.o`) under WSL2 `clang 18.1.3` ASan+UBSan strictly
   via public `sqlite3_*` APIs (`0` internal symbol hacks, `0` `.c` TU includes).
3. **Isolated `TemporaryDirectory()` CVE-Reintroduction (`12/12`):** Reverts each historical fix
   one surgical `.diff` at a time inside disposable directories, rebuilds the affected modular object
   units, and confirms every reversion exits non-zero with its canonical `WITNESS_*` token while
   preserving `live_repo_unchanged = true`.

---

## 2. Complete `H01`–`H12` Coverage Matrix (`sqlite/sqlite@b44d57ea`)

| ID | Advisory | Slot & Subsystem | Upstream C11 Target (`b44d57ea`) | Harness Boundary | Tier-1 Predicate & Canonical `WITNESS_*` Token (`12/12` Caught) |
| :---: | :--- | :--- | :--- | :---: | :--- |
| `H01` | `CVE-2025-29088` | Slot 1 · Lookaside | `src/main.c` (`SQLITE_DBCONFIG_LOOKASIDE` 64-bit `sz * nBig` overflow) | `pure_public_api` | `LookasideConfigSafe` · `WITNESS_H01_LOOKASIDE_OVERFLOW` |
| `H02` | `CVE-2025-3277` | Slot 1 · SQL Funcs | `src/func.c` (`concat_ws()` 32-bit `i64` length sum overflow) | `pure_public_api` | `ConcatWsLenSafe` · `WITNESS_H02_CONCAT_WS_I32_OVERFLOW` |
| `H03` | `CVE-2025-6965` | Slot 1 · Planner | `src/expr.c`, `src/sqliteInt.h` (aggregate term count vs. `SQLITE_LIMIT_COLUMN`) | `pure_public_api` | `AggTermLimitSafe` · `WITNESS_H03_AGG_TERM_LIMIT_BYPASS` |
| `H04` | `CVE-2022-35737` | Slot 1 · Printf | `src/printf.c` (`sqlite3_str_vappendf` `%q`/`%Q`/`%w` signed `i32` overflow) | `pure_public_api` | `PrintfEscapeLenSafe` · `WITNESS_H04_PRINTF_I32_OVERFLOW` |
| `H05` | `CVE-2026-152923` | Slot 2 · FTS5 API | `ext/fts5/fts5_main.c` (`CsrFlagTest(pCsr, FTS5CSR_EOF)` guard on aux calls) | `pure_public_api` | `Fts5AuxCursorSafe` · `WITNESS_H05_FTS5_EOF_CURSOR_UAF` |
| `H06` | `CVE-2026-154739` | Slot 2 · FTS5 NEAR | `ext/fts5/{fts5Int.h,fts5_config.c,fts5_expr.c,fts5_index.c}` (`pgsz` poslist pad) | `pure_public_api` | `Fts5LeafPgszPadSafe` · `WITNESS_H06_FTS5_PGSZ_NEAR_OVERFLOW` |
| `H07` | `CVE-2026-154740` | Slot 2 · FTS5 Merge | `ext/fts5/{fts5_buffer.c,fts5_index.c}` (`fts5MergePrefixLists` bounds) | `pure_public_api` | `Fts5PoslistNextSafe` · `WITNESS_H07_FTS5_PREFIX_MERGE_OVERFLOW` |
| `H08` | `CVE-2026-119374` | Slot 2 · FTS5 Delete | `ext/fts5/fts5_index.c` (`fts5DoSecureDelete` footer key offset check) | `pure_public_api` | `Fts5SecureDeleteFooterSafe` · `WITNESS_H08_FTS5_SECDELETE_OVERRUN` |
| `H09` | `CVE-2026-119378` | Slot 3 · R-Tree [4] | `ext/rtree/rtree.c` (`nodeWrite()` shadow-table schema re-entrancy UAF) | `pure_public_api` | `RtreeNodeWriteSafe` · `WITNESS_H09_RTREE_NODEWRITE_UAF` |
| `H10` | `CVE-2026-156328` | Slot 3 · R-Tree [4] | `ext/rtree/rtree.c` (corrupt parent-chain depth bound against stack overflow) | `pure_public_api` | `RtreeParentDepthSafe` · `WITNESS_H10_RTREE_PARENT_STACK_OVERFLOW` |
| `H11` | `CVE-2026-119379` | Slot 3 · Session | `ext/session/sqlite3session.c` (`aUpdateMask` vs. repeated-table columns) | `pure_public_api` | `SessionTableHeaderMaskSafe` · `WITNESS_H11_SESSION_UPDATEMASK_OVERRUN` |
| `H12` | `CVE-2025-70873` | Slot 3 · Zipfile [5, 6] | `ext/misc/zipfile.c` (`zipfileInflate()` exact `inflate()` length check) | `pure_public_api` | `ZipfileInflateLenSafe` · `WITNESS_H12_ZIPFILE_UNINIT_HEAP_DISCLOSURE` |

---

## 3. Pure-`Init` Lean `4.37.0` Architecture & Exact Per-Module Axiom Audit

All `51` positive Lean modules under `lean/` (`50` project-owned + `1` verbatim vendored
`lean/Vendor/ConstellationCoreSingle.lean`, `161/161` Lake jobs) build under `leanprover/lean4:v4.37.0` [1]
with `moreLeanArgs = ["-DwarningAsError=true", "-Dwarn.sorry=true"]`, `0` Mathlib dependencies,
`0 sorry`, and `0 native_decide`.

### 3.1 First Downstream Consumer of `ConstellationCore v1.3.0` Pillar 8 (`MemLayout`)

`lean/Vendor/ConstellationCoreSingle.lean` (`v1.3.0`, commit `f66bb6f663a1ce311f873d00af393482f5740a67`,
`162,549 B`, `3,513` raw lines / `2,920` stripped code LOC, SHA-256
`1d66f22e3910f7acf3b6439de885912e713f50c7203f043779c43a5a950cfc9f`) is vendored verbatim and
consumed directly across four pillars:

- **`ConstellationCore.MemLayout` (Pillar 8 — `alignPad`, `alignPadFits`, `spansDisjoint`, `adjacent_aligned_spans_disjoint`, `mulFitsBound`):**
  Proves 8-byte lookaside slot alignment (`lookasideClampSz_alignPad_eq`, `lookasideClampSz_alignPadFits`),
  pairwise lookaside slot non-overlap (`lookaside_adjacent_slots_disjoint`), 64-bit byte-budget
  saturation (`lookasideTotalBytes_le_max`), `sqlite3session` column-mask vs. `azCol` span
  disjointness (`sessionMask_azCol_disjoint`), and three-slot compositional memory-region
  disjointness (`threeSlotAlignedRegions_disjoint`).
- **`ConstellationCore.CertComb` (`checkAllZip`, `checkAllZip_sound`, `checkAllDistinctPairs`):**
  Proves pairwise PK-flag verification in `sqlite3session` (`sessionPkFlagsMatch_sound`) and the
  zipped 12-CVE boundary acceptance vector (`twelveCveBoundaryZip_exact`) in `Proofs/Compositional.lean`.
- **`ConstellationCore.ByteSec` (`sliceInBounds`, `sliceInBounds_sound`):** Certifies FTS5 `NEAR`
  poslist buffer window safety (`fts5NearPoslistBuf_sound`), `concat_ws()`/`printf()` output window
  bounds (`H02`, `H04`), and `zipfileInflate()` decoded byte-range containment (`H12`).
- **`ConstellationCore.Protocol` (`TransSys`, `Reachable`, `inv_holds_all_reachable`):** Certifies
  bounded R-Tree parent-chain traversal depth across all reachable parent hops (`rtreeWalk_bounded`, `H10`).

### 3.2 Exact Per-Module Axiom Table (`lean/VerifyAxioms.lean`)

Every project-owned public theorem is pinned via `#guard_msgs (whitespace := lax) in #print axioms`
in `lean/VerifyAxioms.lean` and locked verbatim against this table in `tests/test_sqlite_codecert.py`:

| Module / Namespace | Public Theorems | Exact Axiom Footprint (`0 Classical.choice`, `0 Quot.sound`, `0 sorryAx`) |
| :--- | :---: | :--- |
| `SQLiteCodeCert.Proofs.Slot1Core` | `10` | `3` `[]`, `7` `[propext]` |
| `SQLiteCodeCert.Proofs.Slot2Fts5` | `9` | `8` `[]`, `1` `[propext]` |
| `SQLiteCodeCert.Proofs.Slot3ExtLayout` | `8` | `7` `[]`, `1` `[propext]` |
| `SQLiteCodeCert.Proofs.Compositional` | `4` | `2` `[]`, `2` `[propext]` |
| `SQLiteCodeCert.BugInjection.Historical.*` (`H01`–`H12`) | `48` | `48` `[]`, `0` `[propext]` |
| `SQLiteCodeCert.BugInjection` (`All.lean`) | `1` | `1` `[]`, `0` `[propext]` (`allTwelveHistoricalBugsDisproved`) |
| **Project-Owned Public Total (`VerifyAxioms.lean`)** | **80** | **69** `[]` · **11** `[propext]` · **0** other (`+2` private helper lemmas) |
| Vendored `ConstellationCoreSingle.lean` (`v1.3.0`) | `163` | Pure-`Init` shared canon (`+33` private canon lemmas) |
| **Repository Public Theorem Total** | **243** | `0` Mathlib, `0 sorry`, `0 native_decide` (`278` incl. private) |
| Palomar `lean/Challenge.lean` (`comparator.json`) | `30` `example`s · `39` pins | `29` `[]`, `10` `[propext]`; **5/5** kernels `KERNEL_PARANOID` (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`) |
| Lowercase Negative Controls (`lean/neg/neg_01..12_*.lean`) | **12 / 12** rejected (`rc = 1`) | Genuine kernel `decide` refutations (`0` syntax/import errors, `0` uppercase `Neg*`) |

---

## 4. Live C11 ASan+UBSan Differential Parity & Isolated CVE-Reintroduction

### 4.1 `152/152` Bit-Exact Parity Against Compiled `sqlite/sqlite@b44d57ea`

`lean/EmitGoldenVectors.lean` evaluates all three disjoint slot models directly inside Lean `4.37.0`
and emits `152` deterministic golden vectors (`52` Slot 1 + `50` Slot 2 + `50` Slot 3; `77` accept /
`75` reject; `>= 12`/CVE) to `artifacts/golden_vectors.json` (SHA-256
`b6d3f3794ab0dcb48a55ad3d8df9d8e477d23995fed4eeca6e32842c1d782874`). `harness/c11_parity_runner.py`
links unmodified modular `libsqlite3.a` (+ `zipfile.o`) compiled under WSL2 `clang 18.1.3`
(`-std=c11 -DNDEBUG -O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer -Werror=implicit-function-declaration`):

- **Agreement:** **`152 / 152`** (`agreement_rate = 1.0`, `pearson_r = 1.0`, `0` mismatches,
  **`12/12` `pure_public_api`**).
- **Zero-RAM `> 1 GiB` Probing:** `H01` uses demand-paged anonymous `mmap(..., MAP_NORESERVE)` and
  `H02`/`H04` use a 1 MiB read-only aliased `memfd_create` VMA ring to exercise `> 1 GiB` signed
  32-bit overflow thresholds directly in live SQLite within `< 16 MiB` physical RAM.
- **Runtime Sanitizers & W6 Latch:** **`0`** ASan [2] errors, **`0`** UBSan errors,
  **`zero_day_embargo_triggered = false`**, **`auto_embargo_latched = false`**, verdict
  **`PASS_EXACT_PARITY`**.

### 4.2 Isolated `TemporaryDirectory()` `12/12` CVE-Reintroduction & Disjoint Harbor Seeds

Running `rc trust-audit cve-reintro . --spec artifacts/cve_reintro_spec.json --pretty` reverts each
surgical patch (`patches/H01.diff`..`patches/H12.diff`) inside an ephemeral `TemporaryDirectory()`,
rebuilds only the affected modular SQLite object(s) (rebuilding all `*.o` on `src/sqliteInt.h` in
`H03` and regenerating `fts5.{c,h,o}` on `ext/fts5/*` in `H05`–`H08`), and confirms
**`12 / 12` `PASS_BUG_CAUGHT`** (`silent_pass_mirages = 0`, `compile_errors = 0`,
**`live_repo_unchanged = true`**; `artifacts/rc_cve_reintro_receipt.json`). Live UBSan aborts caught
`H01`, `H02`, and `H04`; live ASan heap-buffer-overflow aborts caught `H06` and `H11`; and
deterministic witness checks caught `H03`, `H05`, `H07`, `H08`, `H09`, `H10`, and `H12`.

In addition, `scripts/emit_exports.py` emits:
- **`artifacts/hf_bug_injection_export.json`:** `12` schema-homogeneous v1.3 C11 bug-injection rows
  (`H01`–`H12`, `language = "c"`, `domain = "c_embedded_sql_database_engine"`, `license = "MIT"`,
  `embargo_status = "clear_public_patched_upstream"`, 3-way LF `patch_sha256` parity).
- **`artifacts/codecert_bench_seeds.json`:** `4` strictly disjoint Harbor benchmark seeds (`0` CVE
  overlap with `H01`–`H12`, all `6` `target_symbols` live-grep verified present at `b44d57ea` HEAD):
  - **`S1` (`CVE-2026-156327`, `ext/misc/sha1.c`):** Call `sqlite3_column_bytes()` strictly after `sqlite3_column_blob()` in `sha1QueryFunc()` (`sha1QueryFunc`, `sqlite3_sha_init`).
  - **`S2` (`CVE-2025-7709`, `ext/fts5/fts5_index.c`):** Prevent 32-bit signed integer overflow in `fts5SegIterAllocTombstone()` (`fts5SegIterAllocTombstone`, `fts5SegIterSetNext`).
  - **`S3` (`CVE-2026-156330`, `ext/fts5/fts5_expr.c`):** Free `sParse.zErr` on error return in `sqlite3Fts5ExprAnd()`.
  - **`S4` (`CVE-2026-11824`, `ext/fts5/fts5_index.c`):** Bounds-check `iTermOff` against `pIter->pLeaf->szLeaf` in `fts5SegIterNextInit()`.

---

## 5. Anti-Goodhart Dual-TCB Summary & Limitations

Post-freeze Dual-TCB auditing (`scripts/trust_audit.py --repo . --self-test --write artifacts/trust_boundary_report.json`,
`63` code files; full breakdown and `+51`-LOC `rc trust-audit boundary` reconciliation in
[`docs/TRUSTED_BASE.md`](TRUSTED_BASE.md)) establishes:

- **Stratum 1 — Tier-1 Security Spec (`SecuritySpec.lean`):** **`67`** LOC (**`1.1865%`** of `5,647`
  project-owned LOC `<= 5.00%`; `0` Lean holes, `0` dangerous C calls, `0` forbidden Python calls).
- **Stratum 2 — Tier-2 Executable Models (`4` files):** **`444`** LOC (`7.8626%`; combined Tier-1 +
  Tier-2 manual audit surface = `511 / 5,647 = 9.0491%`).
- **Stratum 3 — Disjoint Lean Proofs (`45` files):** **`1,256`** LOC (`22.2419%`).
- **Stratum 4 — Safe Host Code (`4` C11 `1,191` LOC + `8` Python `2,689` LOC):** **`3,880`** LOC (`68.7090%`).
- **4-Strata Project-Owned Sum:** `67 + 444 + 1,256 + 3,880 = 5,647` LOC (`100.0000%`,
  `anti_goodhart_vendor_excluded = true`).
- **5-Strata Full-Repo Sum (+ Stratum 5 Vendored Canon `2,920` LOC):** **`8,567`** LOC (full-repo
  Tier-1 ratio `0.7821%`, informational only), plus `8/8` hard-negative self-test checks passing.

**Limitations:** (1) Lean proofs verify source-level models rather than machine code emitted by
`clang 18.1.3`; compiler codegen, ASan/UBSan runtime, zlib, and Linux libc remain in the execution
TCB. (2) `152/152` differential parity and `12/12` TempDir CVE-reintroduction kills empirically
ground the Tier-2 models against `sqlite/sqlite@b44d57ea` but do not constitute an automatic
C11-to-Lean syntactic refinement proof. (3) Multi-process WAL concurrency, power-loss crash
recovery, custom VFS/tokenizer plugins, and microarchitectural side channels are outside scope.

---

## References

[1] L. de Moura and S. Ullrich, "The Lean 4 Theorem Prover and Programming Language," in *Automated Deduction – CADE 28*, Lecture Notes in Computer Science, vol. 12699, pp. 625–635, 2021. DOI: `https://doi.org/10.1007/978-3-030-79876-5_37`

[2] K. Serebryany, D. Bruening, A. Potapenko, and D. Vyukov, "AddressSanitizer: A Fast Address Sanity Checker," in *Proceedings of the 2012 USENIX Annual Technical Conference (USENIX ATC '12)*, pp. 309–318, 2012.

[3] K. Gaffney, M. Prammer, L. Brasfield, D. R. Hipp, D. Kennedy, and J. M. Patel, "SQLite: Past, Present, and Future," *Proceedings of the VLDB Endowment*, vol. 15, no. 12, pp. 3535–3547, August 2022. DOI: `https://doi.org/10.14778/3554821.3554842`

[4] A. Guttman, "R-trees: a dynamic index structure for spatial searching," in *Proceedings of the 1984 ACM SIGMOD International Conference on Management of Data (SIGMOD '84)*, pp. 47–57, 1984. DOI: `https://doi.org/10.1145/602259.602266`

[5] P. Deutsch, "DEFLATE Compressed Data Format Specification version 1.3," IETF RFC 1951, May 1996. DOI: `https://doi.org/10.17487/RFC1951`

[6] P. Deutsch and J.-L. Gailly, "ZLIB Compressed Data Format Specification version 3.3," IETF RFC 1950, May 1996. DOI: `https://doi.org/10.17487/RFC1950`

---

## Attribution & Non-Affiliation Disclaimer

Independent personal research by **Jordan D. Endres** (`Independent Researcher`, Madison, WI ·
ORCID `0009-0007-1081-324X` · [`jordanendres.com`](https://jordanendres.com)) with AI assistance
from **Gemini 4 Neon (XHigh)** (Antigravity); all Pure-`Init` Lean `4.37.0` proofs, `BugInjection/`
disproofs, `lean/neg/` kernel refutations, live C11 ASan+UBSan differential parity runs, isolated
`TemporaryDirectory()` CVE-reintroduction runs, and `5/5` independent kernel replays were
independently machine-verified. Not affiliated with, endorsed by, or sponsored by Hwaci / the SQLite
Development Team, Google LLC, Google DeepMind, Alphabet Inc., Springer Nature / Nature Portfolio,
or Kaggle.
