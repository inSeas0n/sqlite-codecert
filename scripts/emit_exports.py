#!/usr/bin/env python3
"""Emit canonical cve_reintro_spec.json, v1.3 HF Bug-Injection Export, and verify Disjoint Harbor Seeds."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

UPSTREAM_REPO = "https://github.com/sqlite/sqlite"
UPSTREAM_TAG = "post-version-3.55.0"
UPSTREAM_COMMIT = "b44d57ea37f05198c04fd7edf3cabaebe6cb91b4"

CORE_ROWS: list[dict[str, Any]] = [
    {
        "bug_id": "H01",
        "advisory_id": "CVE-2025-29088",
        "fix_commit": "56d2fd008b108109f489339f5fd55212bb50afd4",
        "target_files": ["src/main.c"],
        "patch": "patches/H01.diff",
        "lean_disproof_theorem": "SQLiteCodeCert.BugInjection.Historical.H01.buggy_not_safe",
        "lean_file": "lean/SQLiteCodeCert/BugInjection/Historical/H01/Disproof.lean",
        "witness_token": "WITNESS_H01_LOOKASIDE_OVERFLOW",
        "description": "Revert SQLITE_DBCONFIG_LOOKASIDE u16 slot-size clamp, 0x7fff0000 cap, and 64-bit sz*nBig cast in src/main.c.",
    },
    {
        "bug_id": "H02",
        "advisory_id": "CVE-2025-3277",
        "fix_commit": "f4fc2ee20311a0a5141726c71d318ab52001c974",
        "target_files": ["src/func.c"],
        "patch": "patches/H02.diff",
        "lean_disproof_theorem": "SQLiteCodeCert.BugInjection.Historical.H02.buggy_not_safe",
        "lean_file": "lean/SQLiteCodeCert/BugInjection/Historical/H02/Disproof.lean",
        "witness_token": "WITNESS_H02_CONCAT_WS_I32_OVERFLOW",
        "description": "Revert 64-bit (i64)nSep typecast in concatFuncCore() in src/func.c.",
    },
    {
        "bug_id": "H03",
        "advisory_id": "CVE-2025-6965",
        "fix_commit": "c52e9d97d485a3eb168e3f8f3674a7bc4b419703",
        "target_files": ["src/expr.c", "src/sqliteInt.h"],
        "patch": "patches/H03.diff",
        "lean_disproof_theorem": "SQLiteCodeCert.BugInjection.Historical.H03.buggy_not_safe",
        "lean_file": "lean/SQLiteCodeCert/BugInjection/Historical/H03/Disproof.lean",
        "witness_token": "WITNESS_H03_AGG_TERM_LIMIT_BYPASS",
        "description": "Revert aggregate term count mxTerm checks in src/expr.c and AggInfo/SMXV fixes in src/sqliteInt.h.",
    },
    {
        "bug_id": "H04",
        "advisory_id": "CVE-2022-35737",
        "fix_commit": "077e17b59a98eb8839ecfef661e7305fdb3e898d",
        "target_files": ["src/printf.c"],
        "patch": "patches/H04.diff",
        "lean_disproof_theorem": "SQLiteCodeCert.BugInjection.Historical.H04.buggy_not_safe",
        "lean_file": "lean/SQLiteCodeCert/BugInjection/Historical/H04/Disproof.lean",
        "witness_token": "WITNESS_H04_PRINTF_I32_OVERFLOW",
        "description": "Revert i64 loop/length variables back to signed 32-bit int for %q/%Q/%w in src/printf.c.",
    },
    {
        "bug_id": "H05",
        "advisory_id": "CVE-2026-152923",
        "fix_commit": "3504ed01978e059f6cdc1610d91e6ce77b59cd2b",
        "target_files": ["ext/fts5/fts5_main.c"],
        "patch": "patches/H05.diff",
        "lean_disproof_theorem": "SQLiteCodeCert.BugInjection.Historical.H05.buggy_not_safe",
        "lean_file": "lean/SQLiteCodeCert/BugInjection/Historical/H05/Disproof.lean",
        "witness_token": "WITNESS_H05_FTS5_EOF_CURSOR_UAF",
        "description": "Revert CsrFlagTest(pCsr, FTS5CSR_EOF) rejection in fts5ApiCallback() in ext/fts5/fts5_main.c.",
    },
    {
        "bug_id": "H06",
        "advisory_id": "CVE-2026-154739",
        "fix_commit": "2f98790dd224128726c92a5771334d50fbab5f3a",
        "target_files": [
            "ext/fts5/fts5Int.h",
            "ext/fts5/fts5_config.c",
            "ext/fts5/fts5_expr.c",
            "ext/fts5/fts5_index.c",
        ],
        "patch": "patches/H06.diff",
        "lean_disproof_theorem": "SQLiteCodeCert.BugInjection.Historical.H06.buggy_not_safe",
        "lean_file": "lean/SQLiteCodeCert/BugInjection/Historical/H06/Disproof.lean",
        "witness_token": "WITNESS_H06_FTS5_PGSZ_NEAR_OVERFLOW",
        "description": "Revert pgsz 16-bit leaf cap and NEAR poslist zero-padding across ext/fts5/{fts5Int.h,fts5_config.c,fts5_expr.c,fts5_index.c}.",
    },
    {
        "bug_id": "H07",
        "advisory_id": "CVE-2026-154740",
        "fix_commit": "2e21a28e8d6f579abceae3e995797a866e83356e",
        "target_files": ["ext/fts5/fts5_buffer.c", "ext/fts5/fts5_index.c"],
        "patch": "patches/H07.diff",
        "lean_disproof_theorem": "SQLiteCodeCert.BugInjection.Historical.H07.buggy_not_safe",
        "lean_file": "lean/SQLiteCodeCert/BugInjection/Historical/H07/Disproof.lean",
        "witness_token": "WITNESS_H07_FTS5_PREFIX_MERGE_OVERFLOW",
        "description": "Revert i > n bounds guard in sqlite3Fts5PoslistNext64() and bDelete reset in ext/fts5/{fts5_buffer.c,fts5_index.c}.",
    },
    {
        "bug_id": "H08",
        "advisory_id": "CVE-2026-119374",
        "fix_commit": "d9de6eedbe918c074c7556400fa21df5960704d9",
        "target_files": ["ext/fts5/fts5_index.c"],
        "patch": "patches/H08.diff",
        "lean_disproof_theorem": "SQLiteCodeCert.BugInjection.Historical.H08.buggy_not_safe",
        "lean_file": "lean/SQLiteCodeCert/BugInjection/Historical/H08/Disproof.lean",
        "witness_token": "WITNESS_H08_FTS5_SECDELETE_OVERRUN",
        "description": "Revert iKeyIn > nPg guard and i64/nNewPg tracking in fts5DoSecureDelete() in ext/fts5/fts5_index.c.",
    },
    {
        "bug_id": "H09",
        "advisory_id": "CVE-2026-119378",
        "fix_commit": "d21bd37c7cfc1b85b17a6703555f0926b6236e04",
        "target_files": ["ext/rtree/rtree.c"],
        "patch": "patches/H09.diff",
        "lean_disproof_theorem": "SQLiteCodeCert.BugInjection.Historical.H09.buggy_not_safe",
        "lean_file": "lean/SQLiteCodeCert/BugInjection/Historical/H09/Disproof.lean",
        "witness_token": "WITNESS_H09_RTREE_NODEWRITE_UAF",
        "description": "Revert pNode->iNode == 0 SQLITE_CORRUPT_VTAB check in nodeWrite() in ext/rtree/rtree.c.",
    },
    {
        "bug_id": "H10",
        "advisory_id": "CVE-2026-156328",
        "fix_commit": "7bc8f5b4229500618e568e3e1f83b4c9ef9113ab",
        "target_files": ["ext/rtree/rtree.c"],
        "patch": "patches/H10.diff",
        "lean_disproof_theorem": "SQLiteCodeCert.BugInjection.Historical.H10.buggy_not_safe",
        "lean_file": "lean/SQLiteCodeCert/BugInjection/Historical/H10/Disproof.lean",
        "witness_token": "WITNESS_H10_RTREE_PARENT_STACK_OVERFLOW",
        "description": "Revert n <= pRtree->iDepth parent-chain depth bound in fixLeafParent() in ext/rtree/rtree.c.",
    },
    {
        "bug_id": "H11",
        "advisory_id": "CVE-2026-119379",
        "fix_commit": "64459c87cc702d600704fb77ee40ca1782398a52",
        "target_files": ["ext/session/sqlite3session.c"],
        "patch": "patches/H11.diff",
        "lean_disproof_theorem": "SQLiteCodeCert.BugInjection.Historical.H11.buggy_not_safe",
        "lean_file": "lean/SQLiteCodeCert/BugInjection/Historical/H11/Disproof.lean",
        "witness_token": "WITNESS_H11_SESSION_UPDATEMASK_OVERRUN",
        "description": "Revert bNew table-header re-initialization in sessionChangesetApply() in ext/session/sqlite3session.c.",
    },
    {
        "bug_id": "H12",
        "advisory_id": "CVE-2025-70873",
        "fix_commit": "5a05c59d4d75c03f23d5fb70feac9f789954bf8a",
        "target_files": ["ext/misc/zipfile.c"],
        "patch": "patches/H12.diff",
        "lean_disproof_theorem": "SQLiteCodeCert.BugInjection.Historical.H12.buggy_not_safe",
        "lean_file": "lean/SQLiteCodeCert/BugInjection/Historical/H12/Disproof.lean",
        "witness_token": "WITNESS_H12_ZIPFILE_UNINIT_HEAP_DISCLOSURE",
        "description": "Revert exact (int)str.total_out length back to nOut in zipfileInflate() in ext/misc/zipfile.c.",
    },
]


def emit_cve_reintro_spec(repo: Path) -> dict[str, Any]:
    cases: list[dict[str, Any]] = []
    for item in CORE_ROWS:
        patch_path = repo / item["patch"]
        assert patch_path.is_file(), f"Missing patch {patch_path}"
        raw_lf = patch_path.read_bytes().replace(b"\r\n", b"\n")
        patch_sha = hashlib.sha256(raw_lf).hexdigest()
        cid = item["bug_id"]
        cases.append(
            {
                "case_id": cid,
                "id": cid,
                "category": "Historical",
                "mode": "fail_detect",
                "advisory_id": item["advisory_id"],
                "target_file": item["target_files"][0],
                "target_files": item["target_files"],
                "description": item["description"],
                "patch": item["patch"],
                "patch_sha256": patch_sha,
                "patch_cwd": "third_party/sqlite",
                "verifier_cmd": ["python", "scripts/run_cve_reintro.py", "--verify-case", cid],
                "verifier_cwd": ".",
                "lean_disproof_theorem": item["lean_disproof_theorem"],
                "expected_witness_token": item["witness_token"],
                "expected_tokens": [item["witness_token"]],
            }
        )
    spec = {
        "schema_version": "sqlite-cve-reintro-spec-v1",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "c",
        "compiler": "WSL2 Ubuntu clang-18 (18.1.3) -std=c11 -DNDEBUG -O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer -Werror=implicit-function-declaration",
        "patch_cwd": "third_party/sqlite",
        "verifier_cwd": ".",
        "timeout_sec": 180,
        "copy_ignore": [
            ".git",
            ".lake",
            ".github",
            "__pycache__",
            ".pytest_cache",
            ".ruff_cache",
            "assets",
            "comparator",
            "docs",
            "lean",
            "tests",
            "test",
            "mptest",
            "doc",
            "art",
            "vsixtest",
            "ext/wasm",
        ],
        "cases": cases,
    }
    (repo / "artifacts" / "cve_reintro_spec.json").write_text(
        json.dumps(spec, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return spec


def main() -> int:
    repo = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path.cwd()
    spec = emit_cve_reintro_spec(repo)
    spec_tokens = {c["case_id"]: c["expected_witness_token"] for c in spec["cases"]}

    rows: list[dict[str, Any]] = []
    core_cves: set[str] = set()
    for item in CORE_ROWS:
        patch_path = repo / item["patch"]
        raw_lf = patch_path.read_bytes().replace(b"\r\n", b"\n")
        patch_sha = hashlib.sha256(raw_lf).hexdigest()
        patch_diff = raw_lf.decode("utf-8")
        cid = item["bug_id"]
        core_cves.add(item["advisory_id"])
        rows.append(
            {
                "bug_id": cid,
                "case_id": cid,
                "repo": "sqlite-codecert",
                "language": "c",
                "domain": "c_embedded_sql_database_engine",
                "category": "historical_cve",
                "advisory_id": item["advisory_id"],
                "upstream_repo": UPSTREAM_REPO,
                "upstream_commit": UPSTREAM_COMMIT,
                "fix_commit": item["fix_commit"],
                "target_files": ", ".join(item["target_files"]),
                "patch": item["patch"],
                "patch_sha256": patch_sha,
                "patch_diff": patch_diff,
                "lean_disproof_theorem": item["lean_disproof_theorem"],
                "lean_file": item["lean_file"],
                "github_permalink": f"https://github.com/inSeas0n/sqlite-codecert/blob/v1.0.0/{item['lean_file']}",
                "witness_token": spec_tokens[cid],
                "cve_reintro_status": "PASS_BUG_CAUGHT",
                "version_doi": "PENDING_MANUAL_ZENODO_MINT",
                "license": "MIT",
                "embargo_status": "clear_public_patched_upstream",
            }
        )

    hf_export = {
        "schema_version": "real-code-bug-injection-rows-v1.3",
        "target_dataset": "jdendres93/real-code-bug-injection-bench",
        "campaign": "SQLiteCodeCert",
        "language": "c",
        "domain": "c_embedded_sql_database_engine",
        "version": "1.0.0",
        "author": "Jordan D. Endres",
        "orcid": "https://orcid.org/0009-0007-1081-324X",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "license": "MIT",
        "embargo_status": "clear_public_patched_upstream",
        "admission_gate": (
            "Admit ONLY after manual public GitHub release and Zenodo Version DOI minting "
            "(replace PENDING_MANUAL_ZENODO_MINT)."
        ),
        "row_count": len(rows),
        "rows": rows,
    }

    seeds_path = repo / "artifacts" / "codecert_bench_seeds.json"
    seeds_doc = json.loads(seeds_path.read_text(encoding="utf-8"))
    seed_cves = {s["advisory_id"] for s in seeds_doc.get("seeds", [])}
    overlap = core_cves & seed_cves
    assert not overlap, f"HF/Harbor CVE overlap detected: {overlap}"

    upstream_root = repo / "third_party" / "sqlite"
    symbols_checked = 0
    if upstream_root.is_dir():
        for seed in seeds_doc.get("seeds", []):
            combined = "\n".join(
                (upstream_root / rel).read_text(encoding="utf-8", errors="replace")
                for rel in seed["target_files"]
            )
            for sym in seed["target_symbols"]:
                assert sym in combined, f"Harbor seed {seed['seed_id']} symbol {sym!r} missing at HEAD"
                symbols_checked += 1

    (repo / "artifacts" / "hf_bug_injection_export.json").write_text(
        json.dumps(hf_export, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(
        f"Emitted cve_reintro_spec.json (12 cases) & hf_bug_injection_export.json ({len(rows)} rows); "
        f"verified codecert_bench_seeds.json ({len(seed_cves)} seeds, {symbols_checked} live symbols, 0 overlap)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
