# Trusted Computing Base & Human-Audit Boundary (`docs/TRUSTED_BASE.md`)

`SQLiteCodeCert` partitions human-audited security specifications, line-anchored executable models,
machine-checked Pure-`Init` Lean `4.37.0` proofs, safe host verification harnesses, and vendored
shared proof libraries under a strict **post-freeze Anti-Goodhart Dual-TCB accounting contract**
computed directly from [`artifacts/trust_boundary_report.json`](../artifacts/trust_boundary_report.json)
after freezing all `.lean`, `.c`, `.h`, and `.py` source files.

## 1. Anti-Goodhart Dual-TCB Partition (`63` Frozen Code Files)

To prevent TCB denominator inflation ("Goodharting") via vendored shared libraries,
[`scripts/trust_audit.py`](../scripts/trust_audit.py) enforces **`anti_goodhart_vendor_excluded = true`**:
the verbatim vendored `ConstellationCore v1.3.0` canon (`2,920` stripped code LOC) is **strictly
excluded** from both the numerator and denominator of the project-owned Tier-1 audit budget
(`<= 5.00%`). Both the strict 4-strata project-owned partition and the 5-strata full-repository
sum are reported transparently below.

### 1.1 Strict 4-Strata Project-Owned Partition (`5,647` LOC across `62` Project Files)

| Stratum | Scope & Files | Code LOC | Share of Project LOC | Human Audit Role |
| :--- | :--- | :---: | :---: | :--- |
| **Stratum 1 — Tier-1 Security Spec** | [`lean/SQLiteCodeCert/Spec/SecuritySpec.lean`](../lean/SQLiteCodeCert/Spec/SecuritySpec.lean) (`1` file, `H01`–`H12` + `AllTwelveSQLiteInvariantsHold`) | **67** | **1.1865%** (`<= 5.00%`) | Direct line-by-line human review (`3.7917%` of `1,767` project Lean LOC; `0` imports, `0` forbidden holes) |
| **Stratum 2 — Tier-2 Executable Models** | `lean/SQLiteCodeCert/Spec/{Slot1Core,Slot2Fts5,Slot3ExtLayout,VectorSchema}.lean` (`4` files) | **444** | **7.8626%** | Line-anchored semantic correspondence vs. pinned `sqlite/sqlite@b44d57ea` + `152/152` live ASan+UBSan golden-vector parity |
| **Stratum 3 — Disjoint Lean Proofs** | `Proofs/*.lean` (`4` files, `529` LOC), `BugInjection/{All,Historical/H01..H12/*}.lean` (`37` files, `385` LOC), `{SQLiteCodeCert,Challenge,VerifyAxioms,EmitGoldenVectors}.lean` (`4` files, `342` LOC) (`45` files) | **1,256** | **22.2419%** | Machine-checked by **5/5** independent Lean `4.37.0` kernels (`80` project public theorems: `69 []`, `11 [propext]`; `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`) |
| **Stratum 4 — Safe Host Code** | `4` C11 harness files (`1,191` LOC) + `8` Python runner/audit/verifier/test files (`2,689` LOC) (`12` files) | **3,880** | **68.7090%** | Live WSL2 `clang 18.1.3` ASan+UBSan parity (`152/152`), isolated `TemporaryDirectory()` CVE-reintro (`12/12`), deterministic replay & `8/8` hard-negative self-tests |
| **Project-Owned Disjoint Sum** | **`67 + 444 + 1,256 + 3,880 = 5,647` LOC (`62` project files)** | **5,647** | **100.0000%** | **Combined Tier-1 + Tier-2 manual audit surface: `511 / 5,647 = 9.0491%`** (`partition_sum_exact = true`) |

### 1.2 Full 5-Strata Repository Total (`8,567` LOC across `63` Code Files)

| Stratum | Scope & Files | Code LOC | Share of Full Repo | Audit Role |
| :--- | :--- | :---: | :---: | :--- |
| **Strata 1–4 — Project-Owned Code** | All `62` project-owned `.lean`, `.c`, `.h`, and `.py` files | **5,647** | **65.9157%** | Tier-1 (`67`), Tier-2 (`444`), Disjoint Proofs (`1,256`), Safe Host (`3,880`) |
| **Stratum 5 — Vendored Canon (Excluded from Tier-1 Denominator)** | [`lean/Vendor/ConstellationCoreSingle.lean`](../lean/Vendor/ConstellationCoreSingle.lean) (`ConstellationCore v1.3.0`, verbatim unmodified, `162,549 B`, `3,513` raw lines, `163` public canon theorems) | **2,920** | **34.0843%** | SHA-256 pinned in [`artifacts/constellation_core_pin.json`](../artifacts/constellation_core_pin.json) (`1d66f22e...0cfc9f`, commit `f66bb6f6...0a67`); machine-checked under the same `5/5` Lean `4.37.0` kernels |
| **5-Strata Full-Repo Sum** | **`5,647 + 2,920 = 8,567` LOC (`63` frozen code files)** | **8,567** | **100.0000%** | **Full-repo Tier-1 ratio: `67 / 8,567 = 0.7821%`** (informational only; gate enforced on `1.1865%`) |

- **Security Scans (`artifacts/trust_boundary_report.json`):** `lean_holes_found = {}` (`0` occurrences of `sorry`, `sorryAx`, `admit`, `native_decide` across all `51` positive `.lean` modules), `c_dangerous_calls_found = {}` (`0` occurrences of `system`, `popen`, `execve`, `execl`, `execlp`, `execvp`), and `python_forbidden_calls_found = {}` (`0` occurrences of `eval`, `exec`, `__import__`, `os.system`, `os.popen`, `pickle.loads` via zero-exemption stdlib `tokenize`).
- **Hard-Negative Self-Test (`8/8` Passed):** `anti_goodhart_vendor_excluded`, `reject_c_comment_string_literal_mask`, `reject_lean_sorry_after_quote_char_literal`, `reject_lean_hole_after_primed_ident`, `reject_lean_hole_after_string_literal`, `reject_python_eval_after_string_literal`, `reject_silent_pass_mirage`, and `reject_corrupt_patch_apply`.

### 1.3 Exact Reconciliation vs. `rc trust-audit boundary`

Both [`scripts/trust_audit.py`](../scripts/trust_audit.py) (`artifacts/trust_boundary_report.json`) and
`rc trust-audit boundary . --exclude-dir third_party --exclude-dir neg --pretty`
([`artifacts/rc_trust_boundary_receipt.json`](../artifacts/rc_trust_boundary_receipt.json)) scan the
exact same **`63`** code files (`51` positive `.lean` + `4` C11 `.c`/`.h` + `8` Python `.py`),
reporting `0` `sorry`, `0` critical Lean holes, and `beta_audit = 0.0` (`PASS_BOUNDARY_WITHIN_BUDGET`):

| Metric | `scripts/trust_audit.py` | `rc trust-audit boundary` | Exact Delta & Explanation |
| :--- | :---: | :---: | :--- |
| **Files Scanned** | `63` | `63` | `0` (identical file set; `third_party/` and `lean/neg/` excluded) |
| **Lean Code LOC (`51` files)** | `4,687` (`67 + 444 + 1,256 + 2,920`) | `4,687` (`machine_verified_loc`) | **`0` LOC delta** (exact Lean comment-stripping parity) |
| **Safe Host LOC (`12` files)** | `3,880` (`1,191` C11 + `2,689` Python) | `3,829` (`safe_host_loc`) | **`+51` LOC** — `rc` strips Python triple-quoted docstrings (`"""..."""`), whereas `scripts/trust_audit.py` strips `#` comments only and audits all non-comment/non-string Python tokens via `tokenize` |
| **Full-Repo Code LOC** | `8,567` | `8,516` (`total_loc`) | **`+51` LOC** (100% attributable to Python docstrings above) |

## 2. Line-Anchored Tier-2 Model & Safe Host Breakdown

### 2.1 Tier-2 Executable Models (`444` LOC across `4` Files)

| Tier-2 Model File | Code LOC | Pinned `sqlite/sqlite@b44d57ea` Source Anchor | Covered CVEs |
| :--- | :---: | :--- | :--- |
| [`lean/SQLiteCodeCert/Spec/Slot1Core.lean`](../lean/SQLiteCodeCert/Spec/Slot1Core.lean) | **137** | `src/main.c`, `src/func.c`, `src/expr.c`, `src/sqliteInt.h`, `src/printf.c` | `H01`, `H02`, `H03`, `H04` |
| [`lean/SQLiteCodeCert/Spec/Slot2Fts5.lean`](../lean/SQLiteCodeCert/Spec/Slot2Fts5.lean) | **123** | `ext/fts5/{fts5Int.h,fts5_buffer.c,fts5_config.c,fts5_expr.c,fts5_index.c,fts5_main.c}` | `H05`, `H06`, `H07`, `H08` |
| [`lean/SQLiteCodeCert/Spec/Slot3ExtLayout.lean`](../lean/SQLiteCodeCert/Spec/Slot3ExtLayout.lean) | **117** | `ext/rtree/rtree.c`, `ext/session/sqlite3session.c`, `ext/misc/zipfile.c` | `H09`, `H10`, `H11`, `H12` |
| [`lean/SQLiteCodeCert/Spec/VectorSchema.lean`](../lean/SQLiteCodeCert/Spec/VectorSchema.lean) | **67** | Shared Lean golden-vector JSON schema & deterministic serializer | `H01`–`H12` |
| **Tier-2 Subtotal** | **444** | **14 Core Runtime Files (+ `ext/misc/sha1.c` for S1 = 15 SHA-256-Locked Files)** | **`152 / 152` Parity (`r = 1.0`)** |

### 2.2 Safe Host Surface Breakdown (`3,880` LOC across `12` Files)

| File | Language | Code LOC | Verification Role |
| :--- | :---: | :---: | :--- |
| [`harness/c11_common.h`](../harness/c11_common.h) | C11 | **39** | Shared stdin sentinel (`__NULL__`/`__EMPTY__`), hex decoder, and `RESULT` formatter |
| [`harness/c11_slot1_core.c`](../harness/c11_slot1_core.c) | C11 | **343** | Live ASan+UBSan Slot 1 Core evaluator & witnesses (`H01`–`H04`; zero-RAM `mmap`/`memfd` probes) |
| [`harness/c11_slot2_fts5.c`](../harness/c11_slot2_fts5.c) | C11 | **377** | Live ASan+UBSan Slot 2 FTS5 evaluator & witnesses (`H05`–`H08`) |
| [`harness/c11_slot3_ext_layout.c`](../harness/c11_slot3_ext_layout.c) | C11 | **432** | Live ASan+UBSan Slot 3 R-Tree, Session & Zipfile evaluator & witnesses (`H09`–`H12`) |
| [`harness/c11_parity_runner.py`](../harness/c11_parity_runner.py) | Python | **426** | WSL2 `clang 18.1.3` modular ASan+UBSan cache builder, `152/152` parity scorer & W6 latch |
| [`scripts/audit_live_sqlite.py`](../scripts/audit_live_sqlite.py) | Python | **150** | Read-only W6 live audit verifying `b44d57ea` pin, 12/12 fixes & 0 unpatched defects |
| [`scripts/build_comparator.py`](../scripts/build_comparator.py) | Python | **100** | Deterministic Palomar `comparator.json` & `comparator/sqlite-codecert.json` builder |
| [`scripts/emit_exports.py`](../scripts/emit_exports.py) | Python | **298** | Emits `cve_reintro_spec.json`, `hf_bug_injection_export.json` & checks Harbor seeds |
| [`scripts/run_cve_reintro.py`](../scripts/run_cve_reintro.py) | Python | **205** | Isolated `TemporaryDirectory()` `12/12` CVE-reintroduction callback & standalone runner |
| [`scripts/trust_audit.py`](../scripts/trust_audit.py) | Python | **415** | Anti-Goodhart Dual-TCB scanner, literal-aware Lean/C11/Python lexers & `8/8` self-test |
| [`scripts/verify_all.py`](../scripts/verify_all.py) | Python | **690** | Deterministic single-entry `--strict` verifier (`artifacts/verify_all_report.json`) |
| [`tests/test_sqlite_codecert.py`](../tests/test_sqlite_codecert.py) | Python | **405** | Fail-closed `pytest` suite locking pins, Lean axioms, parity, CVE-reintro, TCB & hygiene |

## 3. Explicit White-Box Instrumentation Boundary (`12 / 12` `pure_public_api`)

All three C11 harnesses link directly against the modular ASan+UBSan-compiled `libsqlite3.a`
(`--disable-amalgamation --disable-tcl --disable-shared --enable-fts5 --enable-rtree --enable-session`
under `clang-18 -std=c11 -DNDEBUG -O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer -Werror=implicit-function-declaration`).
Every single CVE (`H01`–`H12`) exercises SQLite strictly through its public C11 API (`sqlite3.h`),
matching `boundary_tiers` in [`artifacts/c11_parity_receipt.json`](../artifacts/c11_parity_receipt.json) 1-to-1:

| Boundary Tier (`c11_parity_receipt.json`) | Count | CVEs | Harness Binary | Exact Public Upstream Interface |
| :--- | :---: | :--- | :--- | :--- |
| **`pure_public_api`** | **12 / 12** | `H01`–`H12` | `c11_slot1_core` (`H01`–`H04`), `c11_slot2_fts5` (`H05`–`H08`), `c11_slot3_ext_layout` (`H09`–`H12`) | Strictly public `sqlite3_*` APIs (`sqlite3_db_config(SQLITE_DBCONFIG_LOOKASIDE)`, `concat_ws()` via `sqlite3_prepare_v2`/`bind_text`/`step`, aggregate column-limit SQL via `sqlite3_limit(SQLITE_LIMIT_COLUMN)`, `sqlite3_mprintf`/`sqlite3_snprintf` `%q`/`%Q`/`%w`, public FTS5 `CREATE VIRTUAL TABLE ... USING fts5` + shadow-table / `MATCH` / `NEAR` / `secure-delete` SQL, public R-Tree `CREATE VIRTUAL TABLE ... USING rtree` + shadow-table SQL, public `sqlite3session_changeset` / `sqlite3changeset_apply`, and statically linked `zipfile.o` registered via public `sqlite3_zipfile_init` and queried via SQL `SELECT data FROM zipfile(...)` with `-lz`). |
| **`linked_sqlite_internal`** | **0 / 12** | — | — | None required (`0` internal struct/symbol links). |
| **`sole_tu_include`** | **0 / 12** | — | — | None required (`0` `.c` translation-unit inclusions). |

## 4. Modeling Boundaries & Explicit Assumptions

1. **Lean `4.37.0` Kernel & Palomar Replay:** All `80` project public theorems (`69 []`, `11 [propext]`)
   and `163` vendored `ConstellationCore v1.3.0` canon theorems compile in Pure-`Init` Lean `4.37.0`
   (`0` Mathlib, `0 sorryAx`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`), and all `39`
   headline pins in `lean/Challenge.lean` replay across `5/5` independent kernels (`con-leche`,
   `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`).
2. **Compiler, Sanitizer & Runtime TCB:** We trust WSL2 `clang 18.1.3`, the ASan/UBSan runtime
   (`-fno-sanitize=function` for SQLite's indirect virtual-table and VFS dispatch pointers, matching
   strict `-DNDEBUG` ABI parity), Linux x86_64 LP64 libc/zlib, and demand-paged `mmap`/`memfd_create`
   virtual memory aliasing used in `H01`, `H02`, and `H04` to exercise `> 1 GiB` integer-overflow
   boundaries within `< 16 MiB` physical RAM.
3. **Model-to-C11 Correspondence Boundary:** Executable differential parity (`152/152`, `r = 1.0`)
   and `12/12` isolated `TemporaryDirectory()` CVE-reintroduction kills empirically ground the Tier-2
   Lean models against live `sqlite/sqlite@b44d57ea`, but do not constitute an automatic syntactic
   C11-to-Lean refinement proof of the SQLite VM or B-tree pager.
4. **Scoped Invariants & Explicit Exclusions:** Each proof covers the exact patched guard invariant
   for its CVE (`H01`–`H12`) on single-threaded in-memory / local database connections:
   - **`H01` (`src/main.c`):** Models `SQLITE_DBCONFIG_LOOKASIDE` 8-byte alignment, slot-size clamp
     (`sz >= 8`), and 64-bit `sz * nBig <= 0x7fffffff` budget guard via `ConstellationCore.MemLayout`
     (`alignPad`, `alignPadFits`, `spansDisjoint`, `adjacent_aligned_spans_disjoint`, `mulFitsBound`).
   - **`H05` (`ext/fts5/fts5_main.c`):** Targets the HEAD (`b44d57ea`) `CsrFlagTest(pCsr, FTS5CSR_EOF)`
     guard restored on top of pointer-typed FTS5 cursor dispatch (`FTS5_CURSOR_PTR`), triggered via
     public overloaded infix `GLOB` auxiliary-function invocation on an EOF FTS5 cursor.
   - **`H03` (`src/expr.c`, `src/sqliteInt.h`):** Rebuilds all modular `.o` files whenever
     `src/sqliteInt.h` changes during TempDir CVE-reintro to preserve `struct AggInfo` ABI parity.
   - Multi-process WAL locking races, filesystem power-loss crash recovery, custom VFS/tokenizer
     plugins, and speculative/timing side channels are outside the verified scope.
