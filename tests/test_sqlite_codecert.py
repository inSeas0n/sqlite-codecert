#!/usr/bin/env python3
"""Comprehensive fail-closed pytest suite for SQLiteCodeCert (sqlite/sqlite@b44d57ea37f0)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.trust_audit import run_hard_negative_self_tests, scan_trust_boundary  # noqa: E402
from scripts.verify_all import (  # noqa: E402
    EXPECTED_CORE_BYTES,
    EXPECTED_CORE_COMMIT,
    EXPECTED_CORE_SHA256,
    EXPECTED_CORE_VERSION,
    EXPECTED_GOLDEN_SHA256,
    EXPECTED_MODULE_AXIOMS,
    EXPECTED_PER_CASE_VECTORS,
    EXPECTED_UPSTREAM_COMMIT,
    EXPECTED_UPSTREAM_TAG,
    FORBIDDEN_LABELS,
    HOST_LEAK_RE,
    SKIP_DIRS,
    TEXT_EXTS,
    base_env,
    classify_axiom_bucket,
    sha256_lf,
)


def test_upstream_pin_all_15_files() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    assert pin["tag"] == EXPECTED_UPSTREAM_TAG
    assert pin["commit"] == EXPECTED_UPSTREAM_COMMIT
    assert pin["file_count"] == 15
    assert len(pin["files"]) == 15

    up_dir = REPO_ROOT / "third_party" / "sqlite"
    for rel, meta in pin["files"].items():
        assert re.fullmatch(r"[0-9a-f]{64}", meta["sha256_lf"]), f"Bad hash for {rel}"
        if up_dir.is_dir():
            fp = up_dir / rel
            assert fp.is_file(), f"Missing pinned upstream file: {rel}"
            got_sha, got_len = sha256_lf(fp)
            assert got_sha == meta["sha256_lf"], f"SHA-256 drift on {rel}"
            assert got_len == meta["bytes_lf"], f"Byte-length drift on {rel}"


def test_constellation_core_pin_verbatim() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "constellation_core_pin.json").read_text(encoding="utf-8"))
    assert pin["package"] == "ConstellationCore"
    assert pin["version"] == EXPECTED_CORE_VERSION
    assert pin["tag_commit"] == EXPECTED_CORE_COMMIT
    assert pin["bytes"] == EXPECTED_CORE_BYTES
    assert pin["sha256"] == EXPECTED_CORE_SHA256

    vpath = REPO_ROOT / pin["vendored_path"]
    raw = vpath.read_bytes()
    assert b"\r\n" not in raw
    assert len(raw) == EXPECTED_CORE_BYTES
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_CORE_SHA256


def test_golden_vectors_152_and_lean_bit_exact_replay() -> None:
    gv_path = REPO_ROOT / "artifacts" / "golden_vectors.json"
    raw = gv_path.read_bytes()
    assert b"\r\n" not in raw
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_GOLDEN_SHA256

    data = json.loads(raw.decode("utf-8"))
    assert data["total_vectors"] == 152
    assert data["expected_ones"] == 77
    assert data["expected_zeros"] == 75
    assert len(data["vectors"]) == 152

    by_bug: dict[str, list[int]] = {}
    for row in data["vectors"]:
        by_bug.setdefault(row["bug_id"], []).append(int(row["expected_bit"]))

    assert sorted(by_bug.keys()) == [f"H{i:02d}" for i in range(1, 13)]
    for bug_id, bits in by_bug.items():
        exp = EXPECTED_PER_CASE_VECTORS[bug_id]
        assert len(bits) == exp["total"], f"{bug_id} vector count mismatch"
        assert sum(bits) == exp["accept"], f"{bug_id} accept count mismatch"
        assert sum(1 - b for b in bits) == exp["reject"], f"{bug_id} reject count mismatch"

    with tempfile.TemporaryDirectory(prefix="sqlite_pytest_gv_") as td:
        out_p = Path(td) / "gv.json"
        proc = subprocess.run(
            ["lake", "exe", "emit_golden_vectors", "--out", str(out_p)],
            cwd=str(REPO_ROOT / "lean"),
            capture_output=True,
            text=True,
            env=base_env(),
            check=False,
        )
        assert proc.returncode == 0, f"emit_golden_vectors failed: {proc.stderr}"
        assert out_p.read_bytes() == raw


def test_c11_parity_receipt_152_of_152() -> None:
    rep = json.loads((REPO_ROOT / "artifacts" / "c11_parity_receipt.json").read_text(encoding="utf-8"))
    assert rep["upstream_commit"] == EXPECTED_UPSTREAM_COMMIT
    assert rep["golden_vectors_sha256"] == EXPECTED_GOLDEN_SHA256
    assert rep["total_vectors"] == 152
    assert rep["matched_vectors"] == 152
    assert float(rep["agreement_rate"]) == 1.0
    assert float(rep["pearson_r"]) == 1.0
    assert rep["asan_ubsan_errors"] == 0
    assert rep["zero_day_embargo_triggered"] is False
    assert rep["verdict"] == "PASS_EXACT_PARITY"
    assert rep["mismatches"] == []
    assert rep["sanitizer_error_details"] == []
    assert rep["per_case"] == EXPECTED_PER_CASE_VECTORS
    assert rep["harness_binaries"] == {
        "c11_slot1_core": ["H01", "H02", "H03", "H04"],
        "c11_slot2_fts5": ["H05", "H06", "H07", "H08"],
        "c11_slot3_ext_layout": ["H09", "H10", "H11", "H12"],
    }
    assert rep["boundary_tiers"] == {
        "pure_public_api": [
            "H01", "H02", "H03", "H04", "H05", "H06", "H07", "H08", "H09", "H10", "H11", "H12",
        ],
        "linked_sqlite_internal": [],
        "sole_tu_include": [],
    }
    tb_md = (REPO_ROOT / "docs" / "TRUSTED_BASE.md").read_text(encoding="utf-8")
    assert "pure_public_api" in tb_md


def test_cve_reintro_patches_git_apply_and_receipt() -> None:
    spec = json.loads((REPO_ROOT / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    assert spec["upstream_tag"] == EXPECTED_UPSTREAM_TAG
    assert spec["upstream_commit"] == EXPECTED_UPSTREAM_COMMIT
    assert len(spec["cases"]) == 12

    up_dir = REPO_ROOT / spec["patch_cwd"]
    for idx, case in enumerate(spec["cases"], start=1):
        cid = f"H{idx:02d}"
        assert case["case_id"] == cid
        pp = REPO_ROOT / case["patch"]
        assert pp.is_file()
        raw = pp.read_bytes()
        assert b"\r\n" not in raw
        assert hashlib.sha256(raw).hexdigest() == case["patch_sha256"]
        if up_dir.is_dir():
            chk = subprocess.run(
                ["git", "apply", "--check", str(pp.resolve())],
                cwd=str(up_dir),
                capture_output=True,
                text=True,
                env=base_env(),
                check=False,
            )
            assert chk.returncode == 0, f"git apply --check failed on {cid}: {chk.stderr}"

    rec = json.loads((REPO_ROOT / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8"))
    assert rec["repo_root"] == "."
    assert rec["total_cases"] == 12
    assert rec["passed_cases"] == 12
    assert rec["silent_pass_mirages"] == 0
    assert rec["compile_errors"] == 0
    assert rec["live_repo_unchanged"] is True
    assert rec["verdict"] == "PASS_ALL_BUGS_CAUGHT"
    assert [c["case_id"] for c in rec["cases"]] == [f"H{i:02d}" for i in range(1, 13)]
    for c in rec["cases"]:
        assert c["passed"] is True
        assert c["verdict"] == "PASS_BUG_CAUGHT"
        assert int(c["exit_code"]) != 0
        assert len(c["matched_tokens"]) >= 1


def test_verify_axioms_exact_per_module_and_report_table_lock() -> None:
    proc = subprocess.run(
        ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", "VerifyAxioms.lean"],
        cwd=str(REPO_ROOT / "lean"),
        capture_output=True,
        text=True,
        env=base_env(),
        check=False,
    )
    assert proc.returncode == 0, f"VerifyAxioms.lean failed: {proc.stderr}"

    va_txt = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    guard_lines = [ln.strip() for ln in va_txt.splitlines() if ln.strip().startswith("/-- info:")]
    for gl in guard_lines:
        assert not any(b in gl for b in ("Classical.choice", "Quot.sound", "sorryAx", "ofReduceBool")), gl

    counts: dict[str, list[int]] = {k: [0, 0] for k in EXPECTED_MODULE_AXIOMS}
    total = 0
    for gl in guard_lines:
        m = re.match(
            r"^/--\s+info:\s+'([^']+)'\s+(does not depend on any axioms|depends on axioms:\s*\[([^\]]*)\])\s+-/$",
            gl,
        )
        assert m, f"Malformed #guard_msgs line: {gl}"
        name, status, ax_list = m.group(1), m.group(2), m.group(3)
        total += 1
        bucket = classify_axiom_bucket(name)
        assert bucket in counts, f"Unclassified declaration: {name}"
        if status == "does not depend on any axioms":
            counts[bucket][0] += 1
        else:
            axioms = [a.strip() for a in (ax_list or "").split(",") if a.strip()]
            assert axioms == ["propext"], f"Forbidden axioms on {name}: {axioms}"
            counts[bucket][1] += 1

    assert total == 80
    assert sum(v[0] for v in counts.values()) == 69
    assert sum(v[1] for v in counts.values()) == 11
    for mod, expected_pair in EXPECTED_MODULE_AXIOMS.items():
        assert tuple(counts[mod]) == expected_pair, f"Module {mod}: {counts[mod]} != {expected_pair}"

    report_md = (REPO_ROOT / "docs" / "REPORT.md").read_text(encoding="utf-8")
    expected_rows = [
        ("`SQLiteCodeCert.Proofs.Slot1Core`", "`10`", "`3` `[]`, `7` `[propext]`"),
        ("`SQLiteCodeCert.Proofs.Slot2Fts5`", "`9`", "`8` `[]`, `1` `[propext]`"),
        ("`SQLiteCodeCert.Proofs.Slot3ExtLayout`", "`8`", "`7` `[]`, `1` `[propext]`"),
        ("`SQLiteCodeCert.Proofs.Compositional`", "`4`", "`2` `[]`, `2` `[propext]`"),
        ("`SQLiteCodeCert.BugInjection.Historical.*`", "`48`", "`48` `[]`, `0` `[propext]`"),
        ("`SQLiteCodeCert.BugInjection` (`All.lean`)", "`1`", "`1` `[]`, `0` `[propext]`"),
    ]
    for mod_cell, total_cell, split_cell in expected_rows:
        assert mod_cell in report_md, f"docs/REPORT.md missing module row {mod_cell}"
        assert split_cell in report_md, f"docs/REPORT.md missing exact axiom split {split_cell}"
        assert total_cell in report_md


def test_challenge_comparator_and_lowercase_neg_controls() -> None:
    ch_text = (REPO_ROOT / "lean" / "Challenge.lean").read_text(encoding="utf-8")
    examples = re.findall(r"(?m)^example\b", ch_text)
    pins = re.findall(r"(?m)^#print axioms\s+([A-Za-z0-9_.']+)", ch_text)
    assert len(examples) == 30
    assert len(pins) == 39
    assert len(re.findall(r"does not depend on any axioms -/", ch_text)) == 29
    assert len(re.findall(r"depends on axioms: \[propext\] -/", ch_text)) == 10
    guard_txt = "\n".join(ln for ln in ch_text.splitlines() if ln.strip().startswith("/-- info:"))
    assert not any(b in guard_txt for b in ("Classical.choice", "Quot.sound", "sorryAx", "ofReduceBool"))

    comp_root = json.loads((REPO_ROOT / "comparator.json").read_text(encoding="utf-8"))
    comp_sub = json.loads((REPO_ROOT / "comparator" / "sqlite-codecert.json").read_text(encoding="utf-8"))
    assert comp_root == comp_sub
    assert comp_root["solution_module"] == "SQLiteCodeCert"
    assert comp_root["theorem_names"] == pins
    assert comp_root["permitted_axioms"] == ["propext"]
    assert "files" not in comp_root
    assert comp_root["lake_dir"] == "lean"
    assert comp_root["paranoid_kernel_receipt"]["lean_check_level"] == "KERNEL_PARANOID"
    assert len(comp_root["paranoid_kernel_receipt"]["kernels_passed"]) == 5

    neg_dir = REPO_ROOT / "lean" / "neg"
    all_neg = sorted(neg_dir.glob("*.lean"))
    assert [p.name for p in all_neg if p.name.startswith("Neg")] == []
    lower_neg = [p.name for p in all_neg if p.name.startswith("neg_")]
    assert len(lower_neg) == 12


def test_dual_tcb_boundary_self_test_and_doc_lock() -> None:
    live = scan_trust_boundary(REPO_ROOT, tier1_cap_pct=5.0)
    assert live["ok"] is True
    assert live["anti_goodhart_vendor_excluded"] is True
    assert live["security_scans"]["lean_holes_found"] == {}
    assert live["security_scans"]["c_dangerous_calls_found"] == {}
    assert live["security_scans"]["python_forbidden_calls_found"] == {}

    four = live["four_strata_project_owned"]
    five = live["five_strata_repo_sum"]
    assert four["partition_sum_exact"] is True
    assert four["tier1_pct_project_owned"] <= 5.0
    assert four["project_owned_total_loc"] + five["stratum5_vendored_canon_loc"] == five["five_strata_total_loc"]

    st = run_hard_negative_self_tests()
    assert st["ok"] is True
    assert st["passed_checks"] == 8
    assert st["total_checks"] == 8
    assert st["checks"]["anti_goodhart_vendor_excluded"] is True
    assert st["checks"]["reject_c_comment_string_literal_mask"] is True
    assert st["checks"]["reject_lean_hole_after_primed_ident"] is True
    assert st["checks"]["reject_python_eval_after_string_literal"] is True

    saved = json.loads((REPO_ROOT / "artifacts" / "trust_boundary_report.json").read_text(encoding="utf-8"))
    assert saved["ok"] is True
    assert saved["four_strata_project_owned"] == four
    assert saved["five_strata_repo_sum"] == five
    assert saved["self_test"]["ok"] is True

    t1_loc = str(four["stratum1_tier1_security_spec_loc"])
    proj_loc = f"{four['project_owned_total_loc']:,}"
    t1_pct = f"{four['tier1_pct_project_owned']:.4f}%"
    vendor_loc = f"{five['stratum5_vendored_canon_loc']:,}"
    full_loc = f"{five['five_strata_total_loc']:,}"
    full_pct = f"{five['tier1_pct_five_strata']:.4f}%"

    for doc_rel in ("README.md", "docs/TRUSTED_BASE.md", "docs/REPORT.md"):
        txt = (REPO_ROOT / doc_rel).read_text(encoding="utf-8")
        assert t1_loc in txt, f"{doc_rel} missing Tier-1 LOC {t1_loc}"
        assert proj_loc in txt, f"{doc_rel} missing project-owned LOC {proj_loc}"
        assert t1_pct in txt, f"{doc_rel} missing project-owned Tier-1 % {t1_pct}"
        assert vendor_loc in txt, f"{doc_rel} missing vendored canon LOC {vendor_loc}"
        assert full_loc in txt, f"{doc_rel} missing 5-strata full LOC {full_loc}"
        assert full_pct in txt, f"{doc_rel} missing 5-strata Tier-1 % {full_pct}"


def test_hf_export_live_audit_and_harbor_seeds_zero_overlap() -> None:
    live = json.loads((REPO_ROOT / "artifacts" / "live_audit_report.json").read_text(encoding="utf-8"))
    assert live["status"] == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
    assert live["auto_embargo_latched"] is False
    assert live["unpatched_defects_found"] == 0
    assert live["fixes_verified_present"] == 12

    hf = json.loads((REPO_ROOT / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
    seeds = json.loads((REPO_ROOT / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8"))
    assert hf["row_count"] == 12
    assert len(hf["rows"]) == 12
    assert hf["language"] == "c"
    assert hf["license"] == "MIT"
    assert hf["embargo_status"] == "clear_public_patched_upstream"
    assert seeds["seed_count"] == 4
    assert len(seeds["seeds"]) == 4
    assert seeds["core_cve_overlap_count"] == 0

    hf_cves = {r["advisory_id"] for r in hf["rows"]}
    seed_cves = {s["advisory_id"] for s in seeds["seeds"]}
    assert hf_cves.isdisjoint(seed_cves)

    key_sets = {tuple(sorted(r.keys())) for r in hf["rows"]}
    assert len(key_sets) == 1

    for row in hf["rows"]:
        assert row["bug_id"] == row["case_id"]
        pp = REPO_ROOT / row["patch"]
        assert pp.is_file()
        raw_lf = pp.read_bytes().replace(b"\r\n", b"\n")
        assert hashlib.sha256(raw_lf).hexdigest() == row["patch_sha256"]
        assert raw_lf.decode("utf-8") == row["patch_diff"]

    up_dir = REPO_ROOT / "third_party" / "sqlite"
    if up_dir.is_dir():
        sym_count = 0
        for seed in seeds["seeds"]:
            combined = "\n".join(
                (up_dir / rel).read_text(encoding="utf-8", errors="replace") for rel in seed["target_files"]
            )
            for sym in seed["target_symbols"]:
                assert sym in combined, f"Seed {seed['seed_id']} symbol {sym} missing at HEAD"
                sym_count += 1
        assert sym_count == 6


def test_lf_bom_zero_host_path_and_dynamic_embargo_hygiene() -> None:
    bom: list[str] = []
    crlf: list[str] = []
    leaks: list[str] = []
    forbidden: list[str] = []

    ledger_path = REPO_ROOT.parent / "Research" / "decision_workbench" / "constellation_freeze_ledger.json"
    forbidden_slugs: set[str] = set()
    if ledger_path.is_file():
        ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
        for entry in ledger.get("repos", []):
            name = str(entry.get("name", "")).strip().lower()
            status = str(entry.get("status", "")).strip()
            if name and name != "sqlite-codecert" and status in {"T2_EMBARGOED_COORDINATED_DISCLOSURE", "FREEZE_IMMUTABLE", "T2_ACTIVE_IN_FLIGHT"}:
                forbidden_slugs.add(name)

    embargo_hits: list[str] = []
    for root, dirs, filenames in os.walk(REPO_ROOT):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            p = Path(root) / fn
            if p.suffix.lower() not in TEXT_EXTS and fn not in {".gitignore", ".gitattributes", "lean-toolchain"}:
                continue
            rel = p.relative_to(REPO_ROOT).as_posix()
            raw = p.read_bytes()
            if raw.startswith(b"\xef\xbb\xbf"):
                bom.append(rel)
            if b"\r\n" in raw:
                crlf.append(rel)
            txt = raw.decode("utf-8", errors="replace")
            if HOST_LEAK_RE.search(txt):
                leaks.append(rel)
            if any(lbl in txt for lbl in FORBIDDEN_LABELS):
                forbidden.append(rel)
            if forbidden_slugs and not rel.startswith("lean/Vendor/"):
                low = txt.lower()
                for slug in sorted(forbidden_slugs):
                    if slug in low:
                        embargo_hits.append(f"{rel}:{slug}")

    assert bom == [], f"UTF-8 BOM detected: {bom}"
    assert crlf == [], f"CRLF line endings detected: {crlf}"
    assert leaks == [], f"Host-path/username leak detected: {leaks}"
    assert forbidden == [], f"Forbidden label detected: {forbidden}"
    assert embargo_hits == [], f"Non-shipped/embargoed repo mention detected: {embargo_hits}"


def test_metadata_docs_ux_and_total_vectors_lock() -> None:
    required_files = [
        "LICENSE",
        "LICENSE-DATA-CC0",
        "LICENSE-DOCS-CC-BY-4.0",
        "SECURITY.md",
        "CITATION.cff",
        "codemeta.json",
        ".zenodo.json",
        "formalization.yaml",
        "comparator.json",
        "comparator/sqlite-codecert.json",
        "docs/TRUSTED_BASE.md",
        "docs/REPORT.md",
        "assets/hero-light.svg",
        "assets/hero-dark.svg",
        "README.md",
        "llms.txt",
        "AGENTS.md",
        ".github/workflows/ci.yml",
    ]
    for rel in required_files:
        assert (REPO_ROOT / rel).is_file(), f"Missing required archival/UX file: {rel}"

    readme_bytes = (REPO_ROOT / "README.md").read_bytes()
    llms_bytes = (REPO_ROOT / "llms.txt").read_bytes()
    assert len(readme_bytes) <= 8192, f"README.md exceeds 8192 B: {len(readme_bytes)}"
    assert len(llms_bytes) <= 2560, f"llms.txt exceeds 2560 B: {len(llms_bytes)}"

    readme_txt = readme_bytes.decode("utf-8")
    assert "assets/hero-dark.svg" in readme_txt
    assert "assets/hero-light.svg" in readme_txt
    assert "<!-- fleet:constellation:start -->" in readme_txt
    assert "<!-- fleet:constellation:end -->" in readme_txt
    badge_count = len(re.findall(r"https://img\.shields\.io/badge/", readme_txt))
    assert 1 <= badge_count <= 6, f"README badge count {badge_count} outside 1..6"

    sec_txt = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "https://sqlite.org/cves.html" in sec_txt
    assert "https://sqlite.org/forum/forummain" in sec_txt
    assert "third_party/" not in sec_txt

    cm = json.loads((REPO_ROOT / "codemeta.json").read_text(encoding="utf-8"))
    zn = json.loads((REPO_ROOT / ".zenodo.json").read_text(encoding="utf-8"))
    cff = (REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8")
    fyaml = (REPO_ROOT / "formalization.yaml").read_text(encoding="utf-8")

    assert cm["version"] == zn["version"] == "1.0.0"
    assert cm["datePublished"] == cm["dateModified"] == zn["publication_date"]
    assert f'version: "{cm["version"]}"' in cff
    assert f'date-released: "{cm["datePublished"]}"' in cff
    assert zn["license"] == "MIT"
    assert zn["creators"][0]["orcid"] == "0009-0007-1081-324X"
    assert "affiliation" not in zn["creators"][0]
    assert 'version: "v0.4"' in fyaml
    assert 'verification_command: "python scripts/verify_all.py --strict"' in fyaml

    for doc_rel in ("README.md", "llms.txt", "docs/REPORT.md", "formalization.yaml"):
        txt = (REPO_ROOT / doc_rel).read_text(encoding="utf-8")
        assert "152" in txt, f"{doc_rel} missing total_vectors=152"
