VERDICT: PASS_WITH_MINOR_NOTES

Independent, read-only Deep Review of `<repo>` (`#73 SQLiteCodeCert`, `sqlite/sqlite` commit
`b44d57ea37f05198c04fd7edf3cabaebe6cb91b4`, `post-version-3.55.0`, Pure-`Init` Lean `4.37.0`,
vendored `ConstellationCore v1.3.0`) evaluated strictly from live files on disk against
`SQLiteCodeCert_T2_Spec.md`.

*(Review scope: all invariants checked directly against Lean sources, C11 harnesses, Python
tooling, `patches/H01..H12.diff`, `third_party/sqlite` source lines, metadata, and verified
on-disk receipts.)*

## Findings

### P0
None.

### P1
None.

### P2
1. **Pre-seal artifact checkpoint (`SHA256SUMS.txt`, `artifacts/paranoid_audit_receipt.json`, `artifacts/prepublish_gate_receipt.json`, uncommitted tree):**
   - Evidence: `SHA256SUMS.txt`, `artifacts/paranoid_audit_receipt.json`, and `artifacts/prepublish_gate_receipt.json` are generated during final sealing right after citation verification and `rc conference prepublish-gate`.
   - Minimal fix: Complete `citation-checker`, run `rc conference prepublish-gate --require-all`, run 2-pass `agy-verify --write-sha256sums`, and commit locally (`0` remotes, `0` `git push`).

2. **`H06` `leaf_extra` parameter unused in `eval_h06` (`harness/c11_slot2_fts5.c:103`):**
   - Evidence: `eval_h06` casts `(void)leaf_extra;` because SQLite computes FTS5 leaf padding internally from `FTS5_DATA_ZERO_PADDING` (`8` B) and page header overhead; the overflow threshold (`pgsz = 65536` + truncated 64-byte varint `0x81` in `NEAR()`) is exercised dynamically via `eval_h06` and `run_h06_corrupt_near_probe()` (triggering a live ASan heap-buffer-overflow on reverted `patches/H06.diff`).
   - Minimal fix: Non-blocking; `Fts5LeafPgszPadSafe` and `fts5NearPoslistBuf_sound` prove the `<= 65535` padding bound universally in Lean, while live ASan verifies the C11 runtime path.

3. **`H08` abstract-to-live page-size bridge (`harness/c11_slot2_fts5.c:267-315`):**
   - Evidence: When `total_delta > n_pg`, `eval_h08` appends each `deltas[i]` as a `u32` FTS5 varint to the live `t_data` leaf page (and adds an overflow sentinel `blen + 100` whenever `acc_v <= blen` because the live SQLite page exceeds an abstract small `n_pg`), then drives live `DELETE FROM t WHERE rowid = 1` (`fts5DoSecureDelete()`).
   - Minimal fix: Non-blocking; both small abstract rejection boundaries and the `4294967295` `CVE-2026-119374` overflow witness execute through live `fts5DoSecureDelete()`.

4. **`H04` `> 1 MiB` ring specialization (`harness/c11_slot1_core.c:236-240`):**
   - Evidence: For `str_len > 1048576`, `eval_h04` fills the 1 MiB read-only aliased `memfd_create` VMA ring entirely with `'` (`n_quotes == str_len`), keeping peak physical RAM `< 2 MiB` while exercising the exact `2 * 1074000000 + 3 > 2^31 - 1` signed 32-bit overflow boundary (caught by live UBSan on reverted `patches/H04.diff`).
   - Minimal fix: Non-blocking; documented transparently in `docs/TRUSTED_BASE.md` §4.

5. **`H12` `zipfile.c` static object registration (`harness/c11_slot3_ext_layout.c:21, 412-417`):**
   - Evidence: `c11_slot3_ext_layout.c` links `zipfile.o` compiled from unmodified `ext/misc/zipfile.c` (`-DSQLITE_CORE`) and registers it via public `sqlite3_zipfile_init(db, &zErr, NULL)` before running `SELECT data FROM zipfile(?1)` through `sqlite3_prepare_v2`/`sqlite3_step`/`sqlite3_column_blob`.
   - Minimal fix: Non-blocking; explicitly documented in `docs/TRUSTED_BASE.md` §3.

## Blockers
None.

## Verified Invariants
- **Tier-1 Anti-Tautology & Budget:** `lean/SQLiteCodeCert/Spec/SecuritySpec.lean` has `0` imports, `0` Tier-2 calls, and `67` stripped code LOC (`1.1865% <= 5.00%` of `5,647` project-owned LOC; `0.7821%` of `8,567` full-repo LOC including `2,920` LOC vendored canon; `rc trust-audit boundary` confirms `0` LOC delta on all `51` Lean files and `beta_audit = 0.0`).
- **Tier-2 Models, Proofs & Axiom Pins:** Pure-`Init` Lean `4.37.0` (`-DwarningAsError=true -Dwarn.sorry=true`), `0` `sorry`/`sorryAx`/`admit`/`native_decide`/`axiom`/`unsafe`/`partial`/`implemented_by`/`extern` in project-owned `.lean` files; `80` audited project public theorems (`69 []`, `11 [propext]`, `0` `Classical.choice`, `0` `Quot.sound`); `30` `example`s and `39` `#guard_msgs` pins (`29 []`, `10 [propext]`) in `lean/Challenge.lean`, verified across `5/5` Palomar kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`).
- **First `ConstellationCore v1.3.0` Pillar 8 (`MemLayout`) Consumer:** `lean/Vendor/ConstellationCoreSingle.lean` verbatim `v1.3.0` (`162,549` B, `3,513` raw lines / `2,920` code LOC, LF-only, SHA-256 `1d66f22e3910f7acf3b6439de885912e713f50c7203f043779c43a5a950cfc9f`, excluded from Tier-1 denominator via `anti_goodhart_vendor_excluded = true`); Pillar 8 `MemLayout` (`alignPad`, `alignPadFits`, `spansDisjoint`, `adjacent_aligned_spans_disjoint`, `mulFitsBound`), `CertComb.checkAllZip`, `ByteSec.sliceInBounds`, and `Protocol.TransSys` consumed directly in proofs.
- **`BugInjection/Historical/H01..H12`:** `12/12` non-vacuous `0`-`sorry` constructive disproofs aligned with `patches/H01..H12.diff` (`BugInjection/All.lean` bundles `allTwelveHistoricalBugsDisproved`).
- **Negative Controls:** `12/12` lowercase `lean/neg/neg_01..12_*.lean` (`0` uppercase `Neg*`) genuinely refuted by `decide` (`rc = 1`).
- **C11 ASan+UBSan Harnesses & Parity:** `12/12` `pure_public_api` (`0` internal symbol links, `0` `.c` TU includes), `152/152` matched vectors (`77` accept / `75` reject, `agreement_rate = 1.0`, `pearson_r = 1.0`, `0` ASan/UBSan errors, `zero_day_embargo_triggered = false`).
- **CVE-Reintro Isolation:** `TemporaryDirectory()` isolation with modular object rebuilds (full `*.o` unlink on `src/sqliteInt.h` in `H03`, `fts5.{c,h,o}` unlink in `H05`–`H08`), fail-closed `FAIL_SILENT_PASS_MIRAGE`, `third_party/sqlite` clean at `b44d57ea37f05198c04fd7edf3cabaebe6cb91b4`, `12/12 PASS_BUG_CAUGHT` (`3` UBSan + `2` ASan + `7` deterministic witness catches), `live_repo_unchanged = true`.
- **TCB Lexer, Exports & Hygiene:** Literal-aware Lean/C11/Python scanners (`8/8` hard-negative self-tests), `12` schema-homogeneous HF rows with 3-way `patch_sha256` parity, `4` disjoint Harbor seeds (`S1`–`S4`, `0` overlap, `6/6` symbols verified at HEAD), `0` volatile timestamps in `verify_all_report.json`, `0` BOMs/CRLF, `0` workstation-path leaks, `0` `third_party/` Markdown links, `0` embargoed-repo mentions.
- **Metadata & CI:** `formalization.yaml` v0.4 (`declaration:`, Hayden `arXiv:2611.21749` only in `related_formalizations[]`), byte-identical `comparator.json`/`comparator/sqlite-codecert.json`, verbatim `SECURITY.md` SQLite contacts (`https://sqlite.org/cves.html`, `https://sqlite.org/forum/forummain`), `README.md` (`7,748 B <= 8,192 B`), `llms.txt` (`2,444 B <= 2,560 B`), `.github/workflows/ci.yml` (`leanprover/elan`, `set -euo pipefail`), `live_audit_report.json` `CLEAR_PUBLIC_PATCHED_UPSTREAM` (`auto_embargo_latched = false`).

## Residual Risks & Modeling Boundaries
- **Non-refinement & compiler TCB:** Executable differential parity (`152/152`) and `12/12` TempDir CVE-reintro empirically ground Tier-2 Lean models against WSL2 `clang 18.1.3` (`-DNDEBUG -fno-sanitize=function`), not an automated syntactic C11-to-Lean refinement proof or machine-code verification.
- **Out-of-scope concurrency & crash recovery:** Multi-process WAL races, filesystem power-loss recovery, custom VFS/tokenizer plugins, and microarchitectural side channels remain outside the verified scope.
