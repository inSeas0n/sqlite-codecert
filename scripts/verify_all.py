#!/usr/bin/env python3
"""Deterministic single-entry verifier for SQLiteCodeCert (sqlite/sqlite@b44d57ea37f0).

Runs all Pure-Init Lean 4.37.0 build, axiom, Challenge/comparator, golden-vector replay,
12/12 lowercase negative-control, C11 parity/CVE-reintro receipt, live W6 audit,
Anti-Goodhart Dual-TCB + 8/8 hard-negative self-test, HF/Harbor export, text hygiene,
and optional SHA256SUMS checks.

Emits a deterministic JSON report (`artifacts/verify_all_report.json`) with zero volatile
timestamps or `elapsed_sec` fields so repeated `--strict` runs produce zero diff.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.trust_audit import run_hard_negative_self_tests, scan_trust_boundary  # noqa: E402

EXPECTED_UPSTREAM_TAG = "post-version-3.55.0"
EXPECTED_UPSTREAM_COMMIT = "b44d57ea37f05198c04fd7edf3cabaebe6cb91b4"
EXPECTED_CORE_VERSION = "1.3.0"
EXPECTED_CORE_COMMIT = "f66bb6f663a1ce311f873d00af393482f5740a67"
EXPECTED_CORE_SHA256 = "1d66f22e3910f7acf3b6439de885912e713f50c7203f043779c43a5a950cfc9f"
EXPECTED_CORE_BYTES = 162549
EXPECTED_GOLDEN_SHA256 = "b6d3f3794ab0dcb48a55ad3d8df9d8e477d23995fed4eeca6e32842c1d782874"

EXPECTED_MODULE_AXIOMS: dict[str, tuple[int, int]] = {
    "SQLiteCodeCert.Proofs.Slot1Core": (3, 7),
    "SQLiteCodeCert.Proofs.Slot2Fts5": (8, 1),
    "SQLiteCodeCert.Proofs.Slot3ExtLayout": (7, 1),
    "SQLiteCodeCert.Proofs.Compositional": (2, 2),
    "SQLiteCodeCert.BugInjection.Historical": (48, 0),
    "SQLiteCodeCert.BugInjection.All": (1, 0),
}

EXPECTED_PER_CASE_VECTORS: dict[str, dict[str, int]] = {
    "H01": {"total": 14, "matched": 14, "accept": 7, "reject": 7},
    "H02": {"total": 12, "matched": 12, "accept": 6, "reject": 6},
    "H03": {"total": 14, "matched": 14, "accept": 7, "reject": 7},
    "H04": {"total": 12, "matched": 12, "accept": 6, "reject": 6},
    "H05": {"total": 12, "matched": 12, "accept": 6, "reject": 6},
    "H06": {"total": 14, "matched": 14, "accept": 8, "reject": 6},
    "H07": {"total": 12, "matched": 12, "accept": 6, "reject": 6},
    "H08": {"total": 12, "matched": 12, "accept": 6, "reject": 6},
    "H09": {"total": 12, "matched": 12, "accept": 6, "reject": 6},
    "H10": {"total": 12, "matched": 12, "accept": 6, "reject": 6},
    "H11": {"total": 14, "matched": 14, "accept": 7, "reject": 7},
    "H12": {"total": 12, "matched": 12, "accept": 6, "reject": 6},
}

FORBIDDEN_AXIOMS = (
    "Classical.choice",
    "Quot.sound",
    "sorryAx",
    "Lean.ofReduceBool",
    "Lean.trustCompiler",
)

BAD_NEG_ERROR_MARKERS = (
    "unknown module prefix",
    "object file",
    "no such file",
    "unexpected token",
    "expected command",
    "failed to synthesize",
)

SKIP_DIRS = {
    ".git",
    ".lake",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "third_party",
    "build",
    "out",
    "tmp",
}

TEXT_EXTS = {
    ".lean",
    ".py",
    ".c",
    ".h",
    ".sh",
    ".json",
    ".sha256",
    ".toml",
    ".yaml",
    ".yml",
    ".md",
    ".diff",
    ".txt",
    ".svg",
    ".cff",
}

# Construct host-path and local-user leak detector from split raw fragments (0 self-hits).
HOST_LEAK_RE = re.compile(
    r"(?:[A-Za-z]:[/\\](?:Users|Anti" + r"gravity)"
    + r"|/mnt/[a-z]/(?:Users|Anti" + r"gravity)"
    + r"|AppData[/\\]Local[/\\]Temp"
    + r"|\b" + "jd" + "end" + r"\b)",
    re.IGNORECASE,
)

FORBIDDEN_LABELS = (
    "Google " + "Research",
    "Anthro" + "pic",
    "NATURE " + "2-COL",
    "Nature " + "Preprint PDF",
    "analytica" + ".gg",
)


def base_env() -> dict[str, str]:
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["PYTHONUTF8"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    return env


def sha256_raw(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha256_lf(path: Path) -> tuple[str, int]:
    norm = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(norm).hexdigest(), len(norm)


def classify_axiom_bucket(decl_name: str) -> str:
    for prefix in (
        "SQLiteCodeCert.Proofs.Slot1Core.",
        "SQLiteCodeCert.Proofs.Slot2Fts5.",
        "SQLiteCodeCert.Proofs.Slot3ExtLayout.",
        "SQLiteCodeCert.Proofs.Compositional.",
    ):
        if decl_name.startswith(prefix):
            return prefix[:-1]
    if decl_name.startswith("SQLiteCodeCert.BugInjection.Historical."):
        return "SQLiteCodeCert.BugInjection.Historical"
    if decl_name.startswith("SQLiteCodeCert.BugInjection."):
        return "SQLiteCodeCert.BugInjection.All"
    return "UNKNOWN"


def check_pins(repo: Path, failures: list[str]) -> dict[str, Any]:
    up_path = repo / "artifacts" / "upstream_pin.json"
    up = json.loads(up_path.read_text(encoding="utf-8"))
    pinned = up.get("files", {})
    up_ok = (
        up.get("tag") == EXPECTED_UPSTREAM_TAG
        and up.get("commit") == EXPECTED_UPSTREAM_COMMIT
        and up.get("file_count") == 15
        and len(pinned) == 15
    )
    if not up_ok:
        failures.append("upstream_pin.json header or 15-file count mismatch")

    up_dir = repo / "third_party" / "sqlite"
    for rel, meta in sorted(pinned.items()):
        sha = str(meta.get("sha256_lf", ""))
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            up_ok = False
            failures.append(f"upstream_pin invalid sha256_lf for {rel}")
        if up_dir.is_dir():
            fp = up_dir / rel
            if not fp.is_file():
                up_ok = False
                failures.append(f"missing pinned upstream file: {rel}")
                continue
            got_sha, got_len = sha256_lf(fp)
            if got_sha != sha or got_len != int(meta.get("bytes_lf", -1)):
                up_ok = False
                failures.append(f"upstream pin drift on {rel}")

    cc_path = repo / "artifacts" / "constellation_core_pin.json"
    cc = json.loads(cc_path.read_text(encoding="utf-8"))
    vendor_path = repo / str(cc.get("vendored_path", "lean/Vendor/ConstellationCoreSingle.lean"))
    cc_ok = (
        cc.get("version") == EXPECTED_CORE_VERSION
        and cc.get("tag_commit") == EXPECTED_CORE_COMMIT
        and cc.get("sha256") == EXPECTED_CORE_SHA256
        and cc.get("bytes") == EXPECTED_CORE_BYTES
        and vendor_path.is_file()
    )
    if vendor_path.is_file():
        raw = vendor_path.read_bytes()
        if (
            b"\r\n" in raw
            or len(raw) != EXPECTED_CORE_BYTES
            or hashlib.sha256(raw).hexdigest() != EXPECTED_CORE_SHA256
        ):
            cc_ok = False
            failures.append("vendored ConstellationCoreSingle.lean hash/bytes/LF drift")
    else:
        failures.append("missing vendored ConstellationCoreSingle.lean")

    return {
        "upstream_tag": EXPECTED_UPSTREAM_TAG,
        "upstream_commit": EXPECTED_UPSTREAM_COMMIT,
        "upstream_pinned_files_count": len(pinned),
        "upstream_pin_ok": up_ok,
        "constellation_core_version": EXPECTED_CORE_VERSION,
        "constellation_core_sha256": EXPECTED_CORE_SHA256,
        "constellation_core_pin_ok": cc_ok,
    }


def check_lean_tower(repo: Path, failures: list[str]) -> dict[str, Any]:
    lean_dir = repo / "lean"
    env = base_env()

    build_proc = subprocess.run(
        ["lake", "build"],
        cwd=str(lean_dir),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    lake_ok = build_proc.returncode == 0
    if not lake_ok:
        failures.append(f"lake build failed (rc={build_proc.returncode})")

    ax_proc = subprocess.run(
        ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", "VerifyAxioms.lean"],
        cwd=str(lean_dir),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    ax_ok = ax_proc.returncode == 0
    if not ax_ok:
        failures.append(f"VerifyAxioms.lean failed (rc={ax_proc.returncode})")

    va_text = (lean_dir / "VerifyAxioms.lean").read_text(encoding="utf-8")
    zero_count = 0
    propext_count = 0
    forbidden_hits: list[str] = []
    module_counts: dict[str, list[int]] = {k: [0, 0] for k in EXPECTED_MODULE_AXIOMS}
    decl_count = 0

    for line in va_text.splitlines():
        m = re.match(
            r"^/--\s+info:\s+'([^']+)'\s+(does not depend on any axioms|depends on axioms:\s*\[([^\]]*)\])\s+-/$",
            line.strip(),
        )
        if not m:
            continue
        decl_name, status, ax_list = m.group(1), m.group(2), m.group(3)
        decl_count += 1
        bucket = classify_axiom_bucket(decl_name)
        if bucket not in module_counts:
            ax_ok = False
            failures.append(f"unclassified axiom declaration: {decl_name}")
            continue
        if status == "does not depend on any axioms":
            zero_count += 1
            module_counts[bucket][0] += 1
        else:
            axioms = [a.strip() for a in (ax_list or "").split(",") if a.strip()]
            bad = [a for a in axioms if a != "propext" or a in FORBIDDEN_AXIOMS]
            if bad or axioms != ["propext"]:
                ax_ok = False
                forbidden_hits.append(f"{decl_name}:{axioms}")
            else:
                propext_count += 1
                module_counts[bucket][1] += 1

    if decl_count != 80 or zero_count != 69 or propext_count != 11 or forbidden_hits:
        ax_ok = False
        failures.append(
            f"VerifyAxioms counts mismatch: total={decl_count} zero={zero_count} "
            f"propext={propext_count} forbidden={len(forbidden_hits)}"
        )
    for mod, expected_pair in EXPECTED_MODULE_AXIOMS.items():
        if tuple(module_counts[mod]) != expected_pair:
            ax_ok = False
            failures.append(f"VerifyAxioms module {mod}: got {tuple(module_counts[mod])} expected {expected_pair}")

    ch_proc = subprocess.run(
        ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", "Challenge.lean"],
        cwd=str(lean_dir),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    ch_text = (lean_dir / "Challenge.lean").read_text(encoding="utf-8")
    ch_examples = len(re.findall(r"(?m)^example\b", ch_text))
    ch_pins = re.findall(r"(?m)^#print axioms\s+([A-Za-z0-9_.']+)", ch_text)
    ch_guard_zero = len(re.findall(r"does not depend on any axioms -/", ch_text))
    ch_guard_propext = len(re.findall(r"depends on axioms: \[propext\] -/", ch_text))
    ch_ok = (
        ch_proc.returncode == 0
        and ch_examples == 30
        and len(ch_pins) == 39
        and ch_guard_zero == 29
        and ch_guard_propext == 10
    )
    if not ch_ok:
        failures.append(
            f"Challenge.lean gate failed: rc={ch_proc.returncode}, examples={ch_examples}, "
            f"pins={len(ch_pins)}, zero={ch_guard_zero}, propext={ch_guard_propext}"
        )

    comp_root = json.loads((repo / "comparator.json").read_text(encoding="utf-8"))
    comp_sub = json.loads((repo / "comparator" / "sqlite-codecert.json").read_text(encoding="utf-8"))
    comp_ok = (
        comp_root == comp_sub
        and comp_root.get("solution_module") == "SQLiteCodeCert"
        and comp_root.get("theorem_names") == ch_pins
        and comp_root.get("permitted_axioms") == ["propext"]
        and "files" not in comp_root
        and comp_root.get("paranoid_kernel_receipt", {}).get("lean_check_level") == "KERNEL_PARANOID"
        and len(comp_root.get("paranoid_kernel_receipt", {}).get("kernels_passed", [])) == 5
    )
    for rel, expected_sha in sorted(comp_root.get("file_sha256", {}).items()):
        fp = repo / rel
        if not fp.is_file() or sha256_lf(fp)[0] != expected_sha:
            comp_ok = False
            failures.append(f"comparator file_sha256 mismatch on {rel}")
    if not comp_ok:
        failures.append("comparator.json / comparator/sqlite-codecert.json validation failed")

    gv_disk = repo / "artifacts" / "golden_vectors.json"
    gv_disk_bytes = gv_disk.read_bytes()
    gv_disk_sha = hashlib.sha256(gv_disk_bytes).hexdigest()
    gv_replay_ok = gv_disk_sha == EXPECTED_GOLDEN_SHA256
    with tempfile.TemporaryDirectory(prefix="sqlite_gv_replay_") as td:
        tmp_gv = Path(td) / "golden_vectors.json"
        em_proc = subprocess.run(
            ["lake", "exe", "emit_golden_vectors", "--out", str(tmp_gv)],
            cwd=str(lean_dir),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        if em_proc.returncode != 0 or not tmp_gv.is_file() or tmp_gv.read_bytes() != gv_disk_bytes:
            gv_replay_ok = False
            failures.append(f"emit_golden_vectors replay mismatch (rc={em_proc.returncode})")

    gv_doc = json.loads(gv_disk_bytes.decode("utf-8"))
    if (
        gv_doc.get("total_vectors") != 152
        or gv_doc.get("expected_ones") != 77
        or gv_doc.get("expected_zeros") != 75
        or len(gv_doc.get("vectors", [])) != 152
    ):
        gv_replay_ok = False
        failures.append("golden_vectors.json counts mismatch (expected 152 = 77/75)")

    neg_dir = lean_dir / "neg"
    all_neg = sorted(neg_dir.glob("*.lean"))
    neg_files = [p for p in all_neg if p.name.startswith("neg_")]
    upper_neg = [p.name for p in all_neg if p.name.startswith("Neg")]
    neg_rejected = 0
    neg_ok = len(neg_files) == 12 and upper_neg == []
    if upper_neg:
        failures.append(f"uppercase Neg* files prohibited under lean/neg/: {upper_neg}")
    for nf in neg_files:
        np = subprocess.run(
            ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", str(nf)],
            cwd=str(lean_dir),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        combined = (np.stdout + "\n" + np.stderr).lower()
        has_bad = any(m in combined for m in BAD_NEG_ERROR_MARKERS)
        if np.returncode != 0 and "error:" in combined and not has_bad:
            neg_rejected += 1
        else:
            neg_ok = False
            failures.append(f"negative control {nf.name} failed genuine refutation check (rc={np.returncode})")
    if len(neg_files) != 12:
        failures.append(f"expected 12 lowercase neg_*.lean controls, found {len(neg_files)}")

    return {
        "lake_build_ok": lake_ok,
        "verify_axioms_ok": ax_ok,
        "audited_public_theorems": decl_count,
        "zero_axiom_theorems": zero_count,
        "propext_only_theorems": propext_count,
        "forbidden_axiom_count": len(forbidden_hits),
        "per_module_axioms": {
            mod: {"zero_axiom": pair[0], "propext": pair[1], "total": pair[0] + pair[1]}
            for mod, pair in module_counts.items()
        },
        "challenge_ok": ch_ok,
        "challenge_examples": ch_examples,
        "challenge_pins": len(ch_pins),
        "challenge_pins_zero_axiom": ch_guard_zero,
        "challenge_pins_propext": ch_guard_propext,
        "comparator_ok": comp_ok,
        "palomar_kernels_passed": len(comp_root.get("paranoid_kernel_receipt", {}).get("kernels_passed", [])),
        "golden_vectors_replay_ok": gv_replay_ok,
        "golden_vectors_sha256": gv_disk_sha,
        "golden_vectors_total": int(gv_doc.get("total_vectors", 0)),
        "neg_controls_ok": neg_ok,
        "neg_controls_total": len(neg_files),
        "neg_controls_rejected": neg_rejected,
    }


def check_c11_and_exports(repo: Path, failures: list[str]) -> dict[str, Any]:
    parity = json.loads((repo / "artifacts" / "c11_parity_receipt.json").read_text(encoding="utf-8"))
    parity_ok = (
        parity.get("total_vectors") == 152
        and parity.get("matched_vectors") == 152
        and float(parity.get("agreement_rate", 0.0)) == 1.0
        and float(parity.get("pearson_r", 0.0)) == 1.0
        and parity.get("asan_ubsan_errors") == 0
        and parity.get("zero_day_embargo_triggered") is False
        and parity.get("verdict") == "PASS_EXACT_PARITY"
        and parity.get("golden_vectors_sha256") == EXPECTED_GOLDEN_SHA256
        and parity.get("mismatches") == []
        and parity.get("per_case") == EXPECTED_PER_CASE_VECTORS
        and parity.get("harness_binaries")
        == {
            "c11_slot1_core": ["H01", "H02", "H03", "H04"],
            "c11_slot2_fts5": ["H05", "H06", "H07", "H08"],
            "c11_slot3_ext_layout": ["H09", "H10", "H11", "H12"],
        }
        and parity.get("boundary_tiers")
        == {
            "pure_public_api": [
                "H01", "H02", "H03", "H04", "H05", "H06", "H07", "H08", "H09", "H10", "H11", "H12",
            ],
            "linked_sqlite_internal": [],
            "sole_tu_include": [],
        }
    )
    if not parity_ok:
        failures.append("c11_parity_receipt.json failed exact 152/152 parity checks")

    reintro = json.loads((repo / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8"))
    reintro_ok = (
        reintro.get("total_cases") == 12
        and reintro.get("passed_cases") == 12
        and reintro.get("silent_pass_mirages") == 0
        and reintro.get("compile_errors") == 0
        and reintro.get("live_repo_unchanged") is True
        and reintro.get("verdict") == "PASS_ALL_BUGS_CAUGHT"
        and len(reintro.get("cases", [])) == 12
    )
    up_dir = repo / "third_party" / "sqlite"
    for idx, c in enumerate(reintro.get("cases", []), start=1):
        cid = f"H{idx:02d}"
        patch_path = repo / str(c.get("patch", ""))
        if (
            c.get("case_id") != cid
            or c.get("passed") is not True
            or c.get("verdict") != "PASS_BUG_CAUGHT"
            or int(c.get("exit_code", 0)) == 0
            or not c.get("matched_tokens")
            or not patch_path.is_file()
            or sha256_lf(patch_path)[0] != c.get("patch_sha256")
        ):
            reintro_ok = False
            failures.append(f"rc_cve_reintro_receipt case failure on {cid}")
        if up_dir.is_dir() and patch_path.is_file():
            chk = subprocess.run(
                ["git", "apply", "--check", str(patch_path.resolve())],
                cwd=str(up_dir),
                capture_output=True,
                text=True,
                env=base_env(),
                check=False,
            )
            if chk.returncode != 0:
                reintro_ok = False
                failures.append(f"git apply --check failed for {cid}: {chk.stderr.strip()}")
    if not reintro_ok:
        failures.append("rc_cve_reintro_receipt.json failed 12/12 PASS_BUG_CAUGHT checks")

    live_audit = json.loads((repo / "artifacts" / "live_audit_report.json").read_text(encoding="utf-8"))
    live_ok = (
        live_audit.get("status") == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
        and live_audit.get("auto_embargo_latched") is False
        and live_audit.get("unpatched_defects_found") == 0
        and live_audit.get("fixes_verified_present") == 12
    )
    if not live_ok:
        failures.append("live_audit_report.json failed W6 CLEAR_PUBLIC_PATCHED_UPSTREAM check")

    hf = json.loads((repo / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
    seeds = json.loads((repo / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8"))
    hf_rows = hf.get("rows", [])
    seed_rows = seeds.get("seeds", [])
    hf_advisories = {str(r.get("advisory_id", "")) for r in hf_rows}
    seed_advisories = {str(s.get("advisory_id", "")) for s in seed_rows}
    overlap = hf_advisories & seed_advisories

    exports_ok = (
        hf.get("row_count") == 12
        and len(hf_rows) == 12
        and hf.get("language") == "c"
        and hf.get("license") == "MIT"
        and hf.get("embargo_status") == "clear_public_patched_upstream"
        and seeds.get("seed_count") == 4
        and len(seed_rows) == 4
        and seeds.get("core_cve_overlap_count") == 0
        and len(overlap) == 0
    )
    key_sets = {tuple(sorted(r.keys())) for r in hf_rows}
    if len(key_sets) != 1:
        exports_ok = False
        failures.append("HF export rows are not schema-homogeneous")
    for row in hf_rows:
        pp = repo / str(row.get("patch", ""))
        if not pp.is_file():
            exports_ok = False
            failures.append(f"HF export missing patch {row.get('patch')}")
            continue
        raw_lf = pp.read_bytes().replace(b"\r\n", b"\n")
        if (
            row.get("bug_id") != row.get("case_id")
            or hashlib.sha256(raw_lf).hexdigest() != row.get("patch_sha256")
            or raw_lf.decode("utf-8") != row.get("patch_diff")
            or row.get("cve_reintro_status") != "PASS_BUG_CAUGHT"
        ):
            exports_ok = False
            failures.append(f"HF export 3-way patch/schema drift on {row.get('bug_id')}")

    if up_dir.is_dir():
        for seed in seed_rows:
            combined_src = "\n".join(
                (up_dir / rel).read_text(encoding="utf-8", errors="replace")
                for rel in seed.get("target_files", [])
            )
            for sym in seed.get("target_symbols", []):
                if sym not in combined_src:
                    exports_ok = False
                    failures.append(f"Harbor seed {seed.get('seed_id')} symbol {sym} missing at HEAD")
    if not exports_ok:
        failures.append("HF export / Harbor seed manifest validation failed")

    return {
        "c11_parity_ok": parity_ok,
        "c11_total_vectors": int(parity.get("total_vectors", 0)),
        "c11_matched_vectors": int(parity.get("matched_vectors", 0)),
        "c11_pearson_r": float(parity.get("pearson_r", 0.0)),
        "c11_asan_ubsan_errors": int(parity.get("asan_ubsan_errors", -1)),
        "zero_day_embargo_triggered": bool(parity.get("zero_day_embargo_triggered", True)),
        "cve_reintro_ok": reintro_ok,
        "cve_reintro_passed_cases": int(reintro.get("passed_cases", 0)),
        "cve_reintro_live_repo_unchanged": bool(reintro.get("live_repo_unchanged", False)),
        "live_audit_ok": live_ok,
        "exports_ok": exports_ok,
        "hf_export_rows": len(hf_rows),
        "harbor_seeds": len(seed_rows),
        "hf_harbor_overlap": len(overlap),
    }


def check_dual_tcb(repo: Path, failures: list[str]) -> dict[str, Any]:
    tcb = scan_trust_boundary(repo, tier1_cap_pct=5.0)
    st = run_hard_negative_self_tests()
    four = tcb["four_strata_project_owned"]
    five = tcb["five_strata_repo_sum"]

    tcb_ok = (
        bool(tcb["ok"])
        and bool(tcb["anti_goodhart_vendor_excluded"])
        and float(four["tier1_pct_project_owned"]) <= 5.0
        and bool(four["partition_sum_exact"])
        and not tcb["security_scans"]["lean_holes_found"]
        and not tcb["security_scans"]["c_dangerous_calls_found"]
        and not tcb["security_scans"]["python_forbidden_calls_found"]
    )
    st_ok = bool(st["ok"]) and st["passed_checks"] == 8 and st["total_checks"] == 8

    if not tcb_ok:
        failures.append("Dual-TCB boundary check failed")
    if not st_ok:
        failures.append(f"trust_audit hard-negative self-test failed: {st['checks']}")

    return {
        "ok": tcb_ok and st_ok,
        "anti_goodhart_vendor_excluded": bool(tcb["anti_goodhart_vendor_excluded"]),
        "tier1_loc": int(four["stratum1_tier1_security_spec_loc"]),
        "tier2_loc": int(four["stratum2_tier2_models_loc"]),
        "proofs_loc": int(four["stratum3_disjoint_proofs_loc"]),
        "safe_host_loc": int(four["stratum4_safe_host_code_loc"]),
        "project_owned_total_loc": int(four["project_owned_total_loc"]),
        "tier1_pct_project_owned": float(four["tier1_pct_project_owned"]),
        "vendored_canon_loc": int(five["stratum5_vendored_canon_loc"]),
        "five_strata_total_loc": int(five["five_strata_total_loc"]),
        "tier1_pct_five_strata": float(five["tier1_pct_five_strata"]),
        "self_test_ok": st_ok,
        "self_test_passed": int(st["passed_checks"]),
        "self_test_total": int(st["total_checks"]),
    }


def check_text_hygiene(repo: Path, failures: list[str]) -> dict[str, Any]:
    bom_files: list[str] = []
    crlf_files: list[str] = []
    leak_files: list[str] = []
    forbidden_label_files: list[str] = []

    for root, dirs, filenames in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            p = Path(root) / fn
            if p.suffix.lower() not in TEXT_EXTS and fn not in {".gitignore", ".gitattributes", "lean-toolchain"}:
                continue
            rel = p.relative_to(repo).as_posix()
            raw = p.read_bytes()
            if raw.startswith(b"\xef\xbb\xbf"):
                bom_files.append(rel)
            if b"\r\n" in raw:
                crlf_files.append(rel)
            txt = raw.decode("utf-8", errors="replace")
            if HOST_LEAK_RE.search(txt):
                leak_files.append(rel)
            if any(lbl in txt for lbl in FORBIDDEN_LABELS):
                forbidden_label_files.append(rel)

    hygiene_ok = not (bom_files or crlf_files or leak_files or forbidden_label_files)
    if bom_files:
        failures.append(f"UTF-8 BOM detected: {bom_files}")
    if crlf_files:
        failures.append(f"CRLF detected: {crlf_files}")
    if leak_files:
        failures.append(f"host-path or username leak detected: {leak_files}")
    if forbidden_label_files:
        failures.append(f"forbidden label detected: {forbidden_label_files}")

    return {
        "ok": hygiene_ok,
        "bom_count": len(bom_files),
        "crlf_count": len(crlf_files),
        "host_path_leak_count": len(leak_files),
        "forbidden_label_count": len(forbidden_label_files),
    }


def verify_sha256sums_if_present(
    repo: Path,
    report_rel: str,
    pending_report_bytes: bytes | None,
    failures: list[str],
) -> bool:
    sums_path = repo / "SHA256SUMS.txt"
    if not sums_path.is_file():
        return True
    ok = True
    for lineno, raw_line in enumerate(sums_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        m = re.match(r"^([0-9a-f]{64})\s{2}(.+)$", line)
        if not m:
            ok = False
            failures.append(f"SHA256SUMS.txt malformed line {lineno}")
            continue
        expected, rel = m.group(1), m.group(2)
        if rel == report_rel and pending_report_bytes is not None:
            actual = hashlib.sha256(pending_report_bytes).hexdigest()
        else:
            fp = repo / rel
            if not fp.is_file():
                ok = False
                failures.append(f"SHA256SUMS.txt missing file: {rel}")
                continue
            actual = sha256_raw(fp)
        if actual != expected:
            ok = False
            failures.append(f"SHA256SUMS.txt hash mismatch: {rel}")
    return ok


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="SQLiteCodeCert deterministic single-entry verifier")
    ap.add_argument("--repo", default="", help="Repository root path (defaults to script parent)")
    ap.add_argument("--strict", action="store_true", help="Fail closed on all verification gates")
    ap.add_argument(
        "--report-out",
        default="artifacts/verify_all_report.json",
        help="Deterministic JSON output path (relative to repo root or absolute)",
    )
    ap.add_argument("--no-write", action="store_true", help="Do not write JSON report to disk")
    args = ap.parse_args(argv)

    repo = Path(args.repo).resolve() if args.repo else REPO_ROOT
    failures: list[str] = []

    pins = check_pins(repo, failures)
    lean = check_lean_tower(repo, failures)
    c11 = check_c11_and_exports(repo, failures)
    tcb = check_dual_tcb(repo, failures)
    hygiene = check_text_hygiene(repo, failures)

    out_path = Path(args.report_out) if Path(args.report_out).is_absolute() else (repo / args.report_out)
    try:
        report_rel = out_path.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        report_rel = out_path.name

    pre_ok = not failures
    report: dict[str, Any] = {
        "schema_version": "sqlite-codecert-verify-all-v1",
        "project": "SQLiteCodeCert",
        "version": "1.0.0",
        "target": "sqlite/sqlite post-version-3.55.0",
        "ok": pre_ok,
        "verdict": "PASS_ALL_VERIFIED" if pre_ok else "FAIL_VERIFICATION",
        "pins": pins,
        "lean": lean,
        "c11_and_exports": c11,
        "dual_tcb": tcb,
        "text_hygiene": hygiene,
        "sha256sums_verified_when_present": True,
        "failures": list(failures),
    }

    encoded = (json.dumps(report, indent=2) + "\n").encode("utf-8")
    sums_ok = verify_sha256sums_if_present(
        repo,
        report_rel=report_rel,
        pending_report_bytes=None if args.no_write else encoded,
        failures=failures,
    )
    if not sums_ok:
        report["sha256sums_verified_when_present"] = False
        report["ok"] = False
        report["verdict"] = "FAIL_VERIFICATION"
        report["failures"] = list(failures)
        encoded = (json.dumps(report, indent=2) + "\n").encode("utf-8")

    if not args.no_write:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(encoded)

    sys.stdout.write(encoded.decode("utf-8"))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
