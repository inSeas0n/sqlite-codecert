#!/usr/bin/env python3
"""Isolated TemporaryDirectory() 12/12 CVE-Reintroduction Runner for SQLiteCodeCert (#73).

Supports:
  1. Verifier callback mode (`--verify-case H01..H12`) invoked by `rc trust-audit cve-reintro`.
  2. Standalone full-campaign mode (or `--clean-baseline`) iterating all 12 cases inside isolated
     `TemporaryDirectory()` copies, asserting `PASS_BUG_CAUGHT` and `live_repo_unchanged == true`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

UPSTREAM_COMMIT = "b44d57ea37f05198c04fd7edf3cabaebe6cb91b4"


def sha256_lf(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def base_env() -> dict[str, str]:
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["PYTHONUTF8"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    return env


def snapshot_pinned_upstream(repo_root: Path) -> dict[str, str]:
    pin_path = repo_root / "artifacts" / "upstream_pin.json"
    pin = json.loads(pin_path.read_text(encoding="utf-8"))
    upstream = repo_root / "third_party" / "sqlite"
    snap: dict[str, str] = {}
    for rel in sorted(pin.get("files", {}).keys()):
        p = upstream / rel
        snap[rel] = sha256_lf(p) if p.is_file() else "MISSING"
    return snap


def run_verify_case(repo_root: Path, case_id: str) -> int:
    runner = repo_root / "harness" / "c11_parity_runner.py"
    upstream_src = repo_root / "third_party" / "sqlite"
    cmd = [
        sys.executable,
        str(runner),
        "--mode",
        "witness",
        "--case",
        case_id.upper(),
        "--repo-root",
        str(repo_root),
        "--upstream-src",
        str(upstream_src),
    ]
    proc = subprocess.run(cmd, env=base_env())
    return int(proc.returncode)


def run_standalone(repo_root: Path, spec_path: Path, clean_baseline: bool, out_path: Path | None) -> int:
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    cases = spec.get("cases", [])
    if not cases:
        sys.stderr.write("ERROR: spec contains no cases\n")
        return 2

    before_snap = snapshot_pinned_upstream(repo_root)
    upstream_live = repo_root / "third_party" / "sqlite"
    runner = repo_root / "harness" / "c11_parity_runner.py"

    if clean_baseline:
        for item in cases:
            cid = str(item["case_id"])
            rc = run_verify_case(repo_root, cid)
            if rc != 0:
                sys.stderr.write(f"CLEAN_BASELINE_FAIL {cid} rc={rc}\n")
                return 1
            sys.stdout.write(f"CLEAN_BASELINE_PASS {cid}\n")
        return 0

    results: list[dict[str, Any]] = []
    all_passed = True

    for item in cases:
        cid = str(item["case_id"])
        patch_rel = str(item["patch"])
        expected_sha = str(item["patch_sha256"]).lower()
        target_files = list(item.get("target_files") or [item["target_file"]])
        expected_tokens = list(item.get("expected_tokens") or [])
        if item.get("expected_witness_token") and item["expected_witness_token"] not in expected_tokens:
            expected_tokens.append(str(item["expected_witness_token"]))

        patch_path = repo_root / patch_rel
        actual_sha = sha256_lf(patch_path) if patch_path.is_file() else ""
        if actual_sha != expected_sha:
            all_passed = False
            results.append(
                {
                    "case_id": cid,
                    "advisory_id": item.get("advisory_id", ""),
                    "passed": False,
                    "verdict": "FAIL_PATCH_HASH_MISMATCH",
                    "exit_code": None,
                    "matched_tokens": [],
                }
            )
            continue

        with tempfile.TemporaryDirectory(prefix=f"sqlite_reintro_{cid}_") as td:
            iso_upstream = Path(td) / "sqlite"
            for rel in target_files:
                dst_target = iso_upstream / rel
                dst_target.parent.mkdir(parents=True, exist_ok=True)
                dst_target.write_bytes((upstream_live / rel).read_bytes().replace(b"\r\n", b"\n"))

            ap = subprocess.run(
                ["git", "apply", "--unsafe-paths", str(patch_path.resolve())],
                cwd=str(iso_upstream),
                capture_output=True,
                text=True,
                env=base_env(),
            )
            if ap.returncode != 0:
                all_passed = False
                results.append(
                    {
                        "case_id": cid,
                        "advisory_id": item.get("advisory_id", ""),
                        "passed": False,
                        "verdict": "FAIL_PATCH_APPLY",
                        "exit_code": ap.returncode,
                        "detail": ap.stderr.strip(),
                    }
                )
                continue

            cmd = [
                sys.executable,
                str(runner),
                "--mode",
                "witness",
                "--case",
                cid,
                "--repo-root",
                str(repo_root),
                "--upstream-src",
                str(iso_upstream),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, env=base_env(), timeout=180)
            combined = f"{proc.stdout}\n{proc.stderr}"
            matched = [t for t in expected_tokens if t in combined]
            if "COMPILE_ERROR_NOT_WITNESS" in combined:
                verdict = "FAIL_COMPILE_ERROR"
                passed = False
            elif proc.returncode == 0:
                verdict = "FAIL_SILENT_PASS_MIRAGE"
                passed = False
            elif len(matched) == len(expected_tokens) and expected_tokens:
                verdict = "PASS_BUG_CAUGHT"
                passed = True
            else:
                verdict = "FAIL_MISSING_WITNESS_TOKEN"
                passed = False

            if not passed:
                all_passed = False
            results.append(
                {
                    "case_id": cid,
                    "advisory_id": item.get("advisory_id", ""),
                    "target_files": target_files,
                    "patch": patch_rel,
                    "patch_sha256": expected_sha,
                    "passed": passed,
                    "verdict": verdict,
                    "exit_code": int(proc.returncode),
                    "matched_tokens": matched,
                }
            )

    after_snap = snapshot_pinned_upstream(repo_root)
    live_repo_unchanged = before_snap == after_snap
    if not live_repo_unchanged:
        all_passed = False

    passed_count = sum(1 for r in results if r.get("passed"))
    receipt: dict[str, Any] = {
        "schema_version": "sqlite-cve-reintro-receipt-v1",
        "repo_root": ".",
        "target": "sqlite/sqlite post-version-3.55.0",
        "upstream_commit": UPSTREAM_COMMIT,
        "total_cases": len(results),
        "passed_cases": passed_count,
        "silent_pass_mirages": sum(1 for r in results if r.get("verdict") == "FAIL_SILENT_PASS_MIRAGE"),
        "compile_errors": sum(1 for r in results if r.get("verdict") == "FAIL_COMPILE_ERROR"),
        "live_repo_unchanged": live_repo_unchanged,
        "verdict": "PASS_ALL_BUGS_CAUGHT" if all_passed else "FAIL_CVE_REINTRO",
        "cases": results,
    }

    out_text = json.dumps(receipt, indent=2) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(out_text, encoding="utf-8", newline="\n")

    sys.stdout.write(out_text)
    return 0 if all_passed else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Isolated TempDir CVE-reintroduction runner for SQLiteCodeCert (#73)")
    parser.add_argument("--verify-case", default="", help="Single-case callback for rc trust-audit cve-reintro")
    parser.add_argument("--spec", default="artifacts/cve_reintro_spec.json", help="Path to cve_reintro_spec.json")
    parser.add_argument("--clean-baseline", action="store_true", help="Verify 12/12 clean baseline passes (rc=0)")
    parser.add_argument("--write", default="", help="Optional path to write JSON receipt (default: stdout only)")
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parent.parent
    if args.verify_case:
        return run_verify_case(repo_root, args.verify_case)

    spec_path = Path(args.spec) if Path(args.spec).is_absolute() else (repo_root / args.spec)
    out_path = None
    if args.write:
        out_path = Path(args.write) if Path(args.write).is_absolute() else (repo_root / args.write)
    return run_standalone(repo_root, spec_path, args.clean_baseline, out_path)


if __name__ == "__main__":
    raise SystemExit(main())
