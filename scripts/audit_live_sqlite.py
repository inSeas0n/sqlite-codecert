#!/usr/bin/env python3
"""Read-only live audit of pinned sqlite/sqlite@b44d57ea37f0 (W6 defensive auto-embargo check).

Default `--write ""` prints JSON to stdout without modifying tracked files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

EXPECTED_COMMIT = "b44d57ea37f05198c04fd7edf3cabaebe6cb91b4"
EXPECTED_TAG = "post-version-3.55.0"

GUARD_ANCHORS: list[tuple[str, str, str, str]] = [
    ("H01", "CVE-2025-29088", "src/main.c", "if( sz>65528 ) sz = 65528;"),
    ("H02", "CVE-2025-3277", "src/func.c", "(nNotNull-1)*(i64)nSep"),
    ("H03", "CVE-2025-6965", "src/expr.c", "more than %d aggregate terms"),
    ("H04", "CVE-2022-35737", "src/printf.c", "i64 i, j, k, n;"),
    ("H05", "CVE-2026-152923", "ext/fts5/fts5_main.c", "CsrFlagTest(pCsr, FTS5CSR_EOF)"),
    ("H06", "CVE-2026-154739", "ext/fts5/fts5_config.c", "MIN(pgsz, (0xFFFF - FTS5_DATA_PADDING))"),
    ("H07", "CVE-2026-154740", "ext/fts5/fts5_buffer.c", "if( iVal<2 || i>n )"),
    ("H08", "CVE-2026-119374", "ext/fts5/fts5_index.c", "if( iKeyIn>nPg )"),
    ("H09", "CVE-2026-119378", "ext/rtree/rtree.c", "if( pNode->iNode==0 )"),
    ("H10", "CVE-2026-156328", "ext/rtree/rtree.c", "if( pTest==0 && n<=pRtree->iDepth )"),
    ("H11", "CVE-2026-119379", "ext/session/sqlite3session.c", "sessionChangesetNext(pIter, 0, 0,&bNew)"),
    ("H12", "CVE-2025-70873", "ext/misc/zipfile.c", "(int)str.total_out"),
]


def base_env() -> dict[str, str]:
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["PYTHONUTF8"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    return env


def sha256_lf(path: Path) -> tuple[str, int]:
    norm = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(norm).hexdigest(), len(norm)


def run_audit(repo_root: Path) -> dict[str, Any]:
    up_dir = repo_root / "third_party" / "sqlite"
    pin_path = repo_root / "artifacts" / "upstream_pin.json"
    pin = json.loads(pin_path.read_text(encoding="utf-8"))
    defects: list[str] = []
    checks: list[dict[str, Any]] = []

    head_sha = ""
    if up_dir.is_dir():
        p = subprocess.run(
            ["git", "-C", str(up_dir), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            env=base_env(),
            check=False,
        )
        head_sha = p.stdout.strip()
        if p.returncode != 0 or head_sha != EXPECTED_COMMIT:
            defects.append(f"upstream HEAD mismatch: got {head_sha!r}, expected {EXPECTED_COMMIT}")
    else:
        defects.append("third_party/sqlite directory missing")

    pinned_verified = 0
    for rel, meta in sorted(pin.get("files", {}).items()):
        fp = up_dir / rel
        if not fp.is_file():
            defects.append(f"missing pinned upstream file: {rel}")
            continue
        got_sha, got_len = sha256_lf(fp)
        if got_sha != meta.get("sha256_lf") or got_len != int(meta.get("bytes_lf", -1)):
            defects.append(f"pinned upstream digest drift: {rel}")
        else:
            pinned_verified += 1

    fixes_present = 0
    for case_id, cve, rel_file, anchor in GUARD_ANCHORS:
        patch_p = repo_root / "patches" / f"{case_id}.diff"
        src_p = up_dir / rel_file
        anchor_ok = src_p.is_file() and anchor in src_p.read_text(encoding="utf-8", errors="replace")
        apply_ok = False
        if up_dir.is_dir() and patch_p.is_file():
            chk = subprocess.run(
                ["git", "-C", str(up_dir), "apply", "--check", str(patch_p.resolve())],
                capture_output=True,
                text=True,
                env=base_env(),
                check=False,
            )
            apply_ok = chk.returncode == 0
        ok = anchor_ok and apply_ok
        if ok:
            fixes_present += 1
        else:
            defects.append(f"{case_id} ({cve}) fix check failed: anchor_ok={anchor_ok}, apply_ok={apply_ok}")
        checks.append(
            {
                "case_id": case_id,
                "advisory_id": cve,
                "target_file": rel_file,
                "guard_anchor_present": anchor_ok,
                "revert_diff_applies_cleanly": apply_ok,
                "status": "PATCHED_UPSTREAM" if ok else "UNPATCHED_OR_DRIFT",
            }
        )

    parity_path = repo_root / "artifacts" / "c11_parity_receipt.json"
    parity_clean = True
    if parity_path.is_file():
        parity = json.loads(parity_path.read_text(encoding="utf-8"))
        if (
            parity.get("verdict") != "PASS_EXACT_PARITY"
            or parity.get("zero_day_embargo_triggered") is not False
            or int(parity.get("asan_ubsan_errors", 1)) != 0
            or parity.get("mismatches")
        ):
            parity_clean = False
            defects.append("c11_parity_receipt reports mismatch or sanitizer error (W6 embargo)")

    embargo = bool(defects) or not parity_clean
    return {
        "schema_version": "sqlite-live-audit-v1",
        "project": "SQLiteCodeCert",
        "upstream_repo": "https://github.com/sqlite/sqlite",
        "upstream_tag": EXPECTED_TAG,
        "upstream_commit": EXPECTED_COMMIT,
        "head_verified": head_sha == EXPECTED_COMMIT,
        "pinned_files_verified": pinned_verified,
        "pinned_files_total": len(pin.get("files", {})),
        "fixes_verified_present": fixes_present,
        "fixes_total": len(GUARD_ANCHORS),
        "parity_receipt_clean": parity_clean,
        "unpatched_defects_found": len(defects),
        "auto_embargo_latched": embargo,
        "status": "CLEAR_PUBLIC_PATCHED_UPSTREAM" if not embargo else "EMBARGO_AUTO_LATCHED",
        "disclosure_policy": "https://sqlite.org/cves.html",
        "disclosure_contact": "https://sqlite.org/forum/forummain",
        "defects": defects,
        "cases": checks,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Live W6 audit of pinned sqlite/sqlite@b44d57ea37f0")
    ap.add_argument("--repo", default=".", help="Repository root")
    ap.add_argument("--write", default="", help="Optional output path (default: stdout only)")
    ap.add_argument("--pretty", action="store_true", help="Pretty-print JSON")
    args = ap.parse_args(argv)

    repo_root = Path(args.repo).resolve()
    report = run_audit(repo_root)
    text = json.dumps(report, indent=2 if args.pretty or args.write else None) + "\n"
    if args.write:
        out_p = Path(args.write) if Path(args.write).is_absolute() else (repo_root / args.write)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0 if not report["auto_embargo_latched"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
