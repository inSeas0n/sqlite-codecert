<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
    <img alt="SQLiteCodeCert v1.0.0: Pure-Init Lean 4.37.0 and C11 ASan/UBSan Real-Code Formal Verification Suite for sqlite/sqlite post-version-3.55.0" src="assets/hero-light.svg" width="100%">
  </picture>
</p>

<!-- fleet:constellation:start -->
> **[@inSeas0n Research Constellation](https://github.com/inSeas0n)** · [Pillar III · Formal Verification & Silicon](https://jordanendres.com/systems) · Related: [`constellation-core`](https://doi.org/10.5281/zenodo.25448872) · [`valkey-codecert`](https://doi.org/10.5281/zenodo.25482274) · [Agent Index](llms.txt) · [Security Policy](SECURITY.md)
<!-- fleet:constellation:end -->

# SQLiteCodeCert: Pure-Init Lean 4.37.0 & C11 ASan/UBSan Real-Code Formal Verification Suite for `sqlite/sqlite` (`post-version-3.55.0`)

[![Lean 4.37.0](https://img.shields.io/badge/Lean-4.37.0%20Pure--Init-1A73E8)](lean/lean-toolchain)
[![Palomar 5/5](https://img.shields.io/badge/Palomar-5%2F5%20Kernels-0D7A44)](comparator.json)
[![C11 Parity](https://img.shields.io/badge/C11%20ASan%2BUBSan-152%2F152%20(r%3D1.0)-7C3AED)](artifacts/c11_parity_receipt.json)
[![CVE Reintro](https://img.shields.io/badge/TempDir%20CVE--Reintro-12%2F12%20Caught-0D7A44)](artifacts/rc_cve_reintro_receipt.json)
[![Dual TCB](https://img.shields.io/badge/Tier--1%20Dual%20TCB-1.1865%25-C5221F)](docs/TRUSTED_BASE.md)
[![License](https://img.shields.io/badge/License-MIT%20%7C%20CC0%20%7C%20CC--BY--4.0-465366)](LICENSE)

Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`)
real-code formal verification and non-vacuity disproof suite targeting **`sqlite/sqlite`** pinned
read-only at commit **`b44d57ea37f05198c04fd7edf3cabaebe6cb91b4`** (`post-version-3.55.0`,
`2026-12-22`, Public Domain). First downstream formal-verification consumer of verbatim vendored
**`ConstellationCore v1.3.0`** Pillar 8 **`MemLayout`** (`alignPad`, `alignPadFits`, `spansDisjoint`)
and **`CertComb.checkAllZip`**, bridging Lean `4.37.0` models directly to live modular C11 `libsqlite3.a`
compiled under WSL2 `clang 18.1.3` ASan+UBSan (`12/12` `pure_public_api`, `CLEAR_PUBLIC_PATCHED_UPSTREAM`,
`auto_embargo_latched = false`).

## Key Verified Results

| Gate | Measured Result | Artifact / Command |
|---|---|---|
| **Lean 4.37.0 Proof Tower (`lean/`)** | **161 / 161** Lake jobs (`51` positive modules: `50` project + `1` vendored `ConstellationCore v1.3.0`), **80** project public theorems (`69 []`, `11 [propext]`, `0` choice/`Quot.sound`/`sorryAx`) + **163** canon = **243** public total | `cd lean && lake build` · [`lean/VerifyAxioms.lean`](lean/VerifyAxioms.lean) |
| **Palomar `Challenge.lean` 5-Kernel Replay** | **5 / 5 kernels** (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`), **30** anonymous `example`s, **39** `#guard_msgs` pins (`29 []`, `10 [propext]`) | [`comparator.json`](comparator.json) · [`lean/Challenge.lean`](lean/Challenge.lean) |
| **Live C11 ASan+UBSan Parity** | **152 / 152** Lean-emitted vectors (`77` accept / `75` reject, `agreement_rate = 1.0`, `pearson_r = 1.0`, `0` ASan/UBSan errors) across 3 disjoint slot binaries (`12/12` `pure_public_api`) | [`artifacts/c11_parity_receipt.json`](artifacts/c11_parity_receipt.json) · [`harness/c11_parity_runner.py`](harness/c11_parity_runner.py) |
| **`BugInjection/` & Isolated CVE-Reintro** | **12 / 12** constructive disproofs (`0 sorry`) + **12 / 12 `PASS_BUG_CAUGHT`** in isolated `TemporaryDirectory()` (`live_repo_unchanged = true`; `3` UBSan + `2` ASan + `7` deterministic witness kills) | [`artifacts/rc_cve_reintro_receipt.json`](artifacts/rc_cve_reintro_receipt.json) · [`patches/`](patches/) |
| **Anti-Goodhart Dual TCB (`63` Code Files)** | **Tier-1:** `67` LOC (**`1.1865%`** `<= 5.00%` of `5,647` project LOC) · **Tier-2:** `444` LOC · **Proofs:** `1,256` LOC · **Safe Host:** `3,880` LOC · **Vendor (`2,920` LOC):** excluded (`8,567` full-repo, `0.7821%`) | [`docs/TRUSTED_BASE.md`](docs/TRUSTED_BASE.md) · [`artifacts/trust_boundary_report.json`](artifacts/trust_boundary_report.json) |
| **Negative Controls & Disjoint Exports** | **12 / 12** lowercase `lean/neg/neg_*.lean` kernel refutations (`rc = 1`); **8 / 8** hard-negative `trust_audit` self-tests; **15** pinned upstream files; **12** v1.3 HF rows + **4** disjoint Harbor seeds (`S1`–`S4`, `0` overlap) | [`scripts/verify_all.py`](scripts/verify_all.py) · [`docs/REPORT.md`](docs/REPORT.md) |

## `12 / 12` Certified Advisory Matrix (`sqlite/sqlite@b44d57ea`)

| ID | Advisory | Upstream C11 Target | Harness Boundary | Canonical `WITNESS_*` Token (`12/12` Caught) |
| :---: | :--- | :--- | :---: | :--- |
| `H01` | `CVE-2025-29088` | `src/main.c` | `pure_public_api` | `WITNESS_H01_LOOKASIDE_OVERFLOW` |
| `H02` | `CVE-2025-3277` | `src/func.c` | `pure_public_api` | `WITNESS_H02_CONCAT_WS_I32_OVERFLOW` |
| `H03` | `CVE-2025-6965` | `src/expr.c`, `src/sqliteInt.h` | `pure_public_api` | `WITNESS_H03_AGG_TERM_LIMIT_BYPASS` |
| `H04` | `CVE-2022-35737` | `src/printf.c` | `pure_public_api` | `WITNESS_H04_PRINTF_I32_OVERFLOW` |
| `H05` | `CVE-2026-152923` | `ext/fts5/fts5_main.c` | `pure_public_api` | `WITNESS_H05_FTS5_EOF_CURSOR_UAF` |
| `H06` | `CVE-2026-154739` | `ext/fts5/{fts5Int.h,fts5_config.c,fts5_expr.c,fts5_index.c}` | `pure_public_api` | `WITNESS_H06_FTS5_PGSZ_NEAR_OVERFLOW` |
| `H07` | `CVE-2026-154740` | `ext/fts5/{fts5_buffer.c,fts5_index.c}` | `pure_public_api` | `WITNESS_H07_FTS5_PREFIX_MERGE_OVERFLOW` |
| `H08` | `CVE-2026-119374` | `ext/fts5/fts5_index.c` | `pure_public_api` | `WITNESS_H08_FTS5_SECDELETE_OVERRUN` |
| `H09` | `CVE-2026-119378` | `ext/rtree/rtree.c` | `pure_public_api` | `WITNESS_H09_RTREE_NODEWRITE_UAF` |
| `H10` | `CVE-2026-156328` | `ext/rtree/rtree.c` | `pure_public_api` | `WITNESS_H10_RTREE_PARENT_STACK_OVERFLOW` |
| `H11` | `CVE-2026-119379` | `ext/session/sqlite3session.c` | `pure_public_api` | `WITNESS_H11_SESSION_UPDATEMASK_OVERRUN` |
| `H12` | `CVE-2025-70873` | `ext/misc/zipfile.c` | `pure_public_api` | `WITNESS_H12_ZIPFILE_UNINIT_HEAP_DISCLOSURE` |

## Quick Local Verification (`0 B` GPU)

```powershell
# Run from the repository root (`sqlite-codecert/`)
$env:CUDA_VISIBLE_DEVICES = '-1'; $env:HIPPO_TELEMETRY = '0'; $env:CONNECTOME_DISABLE_LEDGER = '1'; $env:ELAN_NO_UPDATE = '1'; $env:PYTHONUTF8 = '1'
Push-Location lean; lake build; Pop-Location
python scripts/trust_audit.py --repo . --self-test --pretty
python scripts/verify_all.py --strict
uv run --no-project --with pytest pytest tests/ -v -p no:cacheprovider
```

## Attribution, Licensing & Non-Affiliation

- **Author:** Jordan D. Endres (`Independent Researcher`, Madison, WI · ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X) · [`jordanendres.com`](https://jordanendres.com))
- **AI Verification Assistance:** Developed with AI assistance from **Gemini 4 Neon (XHigh)** (Antigravity); all Lean `4.37.0` proofs, disproofs, negative controls, C11 ASan+UBSan parity checks, isolated TempDir CVE-reintroduction runs, and `5/5` kernel replays were independently machine-verified.
- **Licenses:** Code: [`MIT`](LICENSE) · Data & receipts: [`CC0-1.0`](LICENSE-DATA-CC0) · Documentation: [`CC-BY-4.0`](LICENSE-DOCS-CC-BY-4.0). Upstream `sqlite/sqlite` is in the Public Domain (`blessing`).
- **Affiliation Disclaimer:** Independent personal research by Jordan D. Endres; not affiliated with, endorsed by, or sponsored by Hwaci / the SQLite Development Team, Google LLC, Google DeepMind, Alphabet Inc., Springer Nature / Nature Portfolio, or Kaggle.
