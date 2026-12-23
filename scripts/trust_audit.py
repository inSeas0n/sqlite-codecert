#!/usr/bin/env python3
"""Anti-Goodhart Dual-TCB boundary auditor and hard-negative self-test for SQLiteCodeCert.

Enforces:
- 4-strata project-owned partition:
    Stratum 1 (Tier-1 SecuritySpec): lean/SQLiteCodeCert/Spec/SecuritySpec.lean (<= 5.0% project LOC)
    Stratum 2 (Tier-2 Models):       lean/SQLiteCodeCert/Spec/{VectorSchema,Slot1Core,Slot2Fts5,Slot3ExtLayout}.lean
    Stratum 3 (Disjoint Proofs):     remaining lean/**/*.lean (excluding Vendor/ and lean/neg/)
    Stratum 4 (Safe Host Code):      harness/*.{c,h,py}, scripts/*.py, comparator/*.py, tests/*.py
- Stratum 5 (Vendored Shared Proof Canon): lean/Vendor/ConstellationCoreSingle.lean (`v1.3.0`)
  STRICTLY EXCLUDED from both Tier-1 numerator and denominator.
- String/char-literal-aware C11 lexer, primed-ident/char-literal-aware Lean scanner,
  and zero-exemption Python `tokenize` scanner.
"""

from __future__ import annotations

import argparse
import io
import json
import re
import subprocess
import sys
import tempfile
import tokenize
from pathlib import Path
from typing import Any

TIER1_FILES = {"lean/SQLiteCodeCert/Spec/SecuritySpec.lean"}
TIER2_FILES = {
    "lean/SQLiteCodeCert/Spec/VectorSchema.lean",
    "lean/SQLiteCodeCert/Spec/Slot1Core.lean",
    "lean/SQLiteCodeCert/Spec/Slot2Fts5.lean",
    "lean/SQLiteCodeCert/Spec/Slot3ExtLayout.lean",
}
VENDOR_PREFIX = "lean/Vendor/"
EXCLUDED_DIRS = {
    "third_party", ".git", ".lake", "__pycache__",
    ".pytest_cache", ".ruff_cache", ".venv", "out", "tmp", "bin", "build",
}
LEAN_HOLE_RE = re.compile(r"\b(sorry|sorryAx|admit|native_decide)\b")
LEAN_CHAR_LIT_RE = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[^\n])|[^'\\\n])'")
C_DANGEROUS_RE = re.compile(r"\b(system|popen|execve|execl|execlp|execvp)\s*\(")
PY_FORBIDDEN_CALLS = {"eval", "exec", "__import__"}
PY_FORBIDDEN_ATTRS = {("os", "system"), ("os", "popen"), ("pickle", "loads")}


def _is_lean_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "'")


def strip_lean_comments(src: str) -> str:
    """Strip Lean line (--) and nested block (/- ... -/) comments preserving string/char literals."""
    out: list[str] = []
    i, n, depth, in_str = 0, len(src), 0, False
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if depth > 0:
            if ch == "/" and nxt == "-":
                depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "'" and (i == 0 or not _is_lean_ident_char(src[i - 1])):
            m = LEAN_CHAR_LIT_RE.match(src, i)
            if m:
                out.append(m.group(0))
                i = m.end()
            else:
                out.append(ch)
                i += 1
        elif ch == "/" and nxt == "-":
            depth = 1
            i += 2
        elif ch == "-" and nxt == "-":
            while i < n and src[i] != "\n":
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def strip_lean_literals_for_scan(code: str) -> str:
    """Mask Lean double-quoted strings and single-line char literals without matching primed idents."""
    out: list[str] = []
    i, n = 0, len(code)
    while i < n:
        ch = code[i]
        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                if code[i] == '"':
                    out.append('"')
                    i += 1
                    break
                out.append("\n" if code[i] == "\n" else " ")
                i += 1
            continue
        if ch == "'" and (i == 0 or not _is_lean_ident_char(code[i - 1])):
            m = LEAN_CHAR_LIT_RE.match(code, i)
            if m:
                out.append("'" + (" " * (m.end() - i - 2)) + "'")
                i = m.end()
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_c_comments(src: str) -> str:
    """String- and char-literal-aware C11 comment stripper."""
    out: list[str] = []
    i, n = 0, len(src)
    in_block = in_str = in_char = False
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if in_char:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_char = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "'":
            in_char = True
            out.append(ch)
            i += 1
        elif ch == "/" and nxt == "*":
            in_block = True
            i += 2
        elif ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def strip_c_literals_for_scan(code: str) -> str:
    out: list[str] = []
    i, n = 0, len(code)
    while i < n:
        ch = code[i]
        if ch in ('"', "'"):
            q = ch
            out.append(q)
            i += 1
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                if code[i] == q:
                    out.append(q)
                    i += 1
                    break
                out.append("\n" if code[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def scan_lean_holes(src: str) -> list[str]:
    stripped = strip_lean_literals_for_scan(strip_lean_comments(src))
    return sorted(set(LEAN_HOLE_RE.findall(stripped)))


def scan_c_dangerous_calls(src: str) -> list[str]:
    stripped = strip_c_literals_for_scan(strip_c_comments(src))
    return sorted(set(C_DANGEROUS_RE.findall(stripped)))


def scan_python_forbidden_calls(src: str) -> list[str]:
    """Zero-exemption Python tokenize scanner ignoring COMMENT/STRING tokens."""
    found: set[str] = set()
    toks: list[tokenize.TokenInfo] = []
    for tok in tokenize.generate_tokens(io.StringIO(src).readline):
        if tok.type in (tokenize.COMMENT, tokenize.STRING, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT):
            continue
        toks.append(tok)
    for idx, tok in enumerate(toks):
        if tok.type == tokenize.NAME and idx + 1 < len(toks) and toks[idx + 1].string == "(":
            prev_dot = idx >= 1 and toks[idx - 1].string == "."
            if not prev_dot and tok.string in PY_FORBIDDEN_CALLS:
                found.add(tok.string)
            elif prev_dot and idx >= 2 and (toks[idx - 2].string, tok.string) in PY_FORBIDDEN_ATTRS:
                found.add(f"{toks[idx - 2].string}.{tok.string}")
    return sorted(found)


def strip_py_comments(src: str) -> str:
    return "\n".join(ln for ln in src.splitlines() if ln.strip() and not ln.strip().startswith("#"))


def count_nonempty_lines(text: str) -> int:
    return sum(1 for ln in text.splitlines() if ln.strip())


def evaluate_reintro_verdict(return_code: int, output_text: str, expected_token: str) -> str:
    if return_code == 0:
        return "FAIL_SILENT_PASS_MIRAGE"
    if expected_token and expected_token in output_text:
        return "PASS_BUG_CAUGHT"
    if "AddressSanitizer" in output_text or "UndefinedBehaviorSanitizer" in output_text:
        return "PASS_BUG_CAUGHT"
    return "FAIL_UNEXPECTED_NONZERO"


def scan_trust_boundary(repo_root: Path, tier1_cap_pct: float = 5.0) -> dict[str, Any]:
    strata: dict[str, list[dict[str, Any]]] = {
        "stratum1_tier1_security_spec": [],
        "stratum2_tier2_models": [],
        "stratum3_disjoint_proofs": [],
        "stratum4_safe_host_code": [],
        "stratum5_vendored_canon": [],
    }
    lean_holes: dict[str, list[str]] = {}
    c_dangerous: dict[str, list[str]] = {}
    py_forbidden: dict[str, list[str]] = {}

    for p in sorted(repo_root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(repo_root).parts
        if any(part in EXCLUDED_DIRS for part in rel_parts):
            continue
        rel = p.relative_to(repo_root).as_posix()
        if rel.startswith("lean/neg/"):
            continue
        if p.suffix == ".lean":
            raw = p.read_text(encoding="utf-8")
            loc = count_nonempty_lines(strip_lean_comments(raw))
            holes = scan_lean_holes(raw)
            if holes:
                lean_holes[rel] = holes
            entry = {"path": rel, "loc": loc}
            if rel.startswith(VENDOR_PREFIX):
                strata["stratum5_vendored_canon"].append(entry)
            elif rel in TIER1_FILES:
                strata["stratum1_tier1_security_spec"].append(entry)
            elif rel in TIER2_FILES:
                strata["stratum2_tier2_models"].append(entry)
            else:
                strata["stratum3_disjoint_proofs"].append(entry)
        elif p.suffix in (".c", ".h") and rel_parts[0] in ("harness", "patches", "scripts"):
            raw = p.read_text(encoding="utf-8")
            loc = count_nonempty_lines(strip_c_comments(raw))
            bad = scan_c_dangerous_calls(raw)
            if bad:
                c_dangerous[rel] = bad
            strata["stratum4_safe_host_code"].append({"path": rel, "loc": loc})
        elif p.suffix == ".py" and rel_parts[0] in ("harness", "scripts", "comparator", "tests"):
            raw = p.read_text(encoding="utf-8")
            loc = count_nonempty_lines(strip_py_comments(raw))
            bad_py = scan_python_forbidden_calls(raw)
            if bad_py:
                py_forbidden[rel] = bad_py
            strata["stratum4_safe_host_code"].append({"path": rel, "loc": loc})

    s1 = sum(x["loc"] for x in strata["stratum1_tier1_security_spec"])
    s2 = sum(x["loc"] for x in strata["stratum2_tier2_models"])
    s3 = sum(x["loc"] for x in strata["stratum3_disjoint_proofs"])
    s4 = sum(x["loc"] for x in strata["stratum4_safe_host_code"])
    s5 = sum(x["loc"] for x in strata["stratum5_vendored_canon"])
    project_owned = s1 + s2 + s3 + s4
    five_total = project_owned + s5
    t1_owned = round(100.0 * s1 / project_owned, 4) if project_owned else 0.0
    t1_five = round(100.0 * s1 / five_total, 4) if five_total else 0.0
    ok = project_owned > 0 and s1 > 0 and t1_owned <= tier1_cap_pct and not lean_holes and not c_dangerous and not py_forbidden
    return {
        "schema_version": "anti-goodhart-dual-tcb-v1",
        "anti_goodhart_vendor_excluded": True,
        "tier1_cap_pct": tier1_cap_pct,
        "ok": ok,
        "four_strata_project_owned": {
            "stratum1_tier1_security_spec_loc": s1,
            "stratum2_tier2_models_loc": s2,
            "stratum3_disjoint_proofs_loc": s3,
            "stratum4_safe_host_code_loc": s4,
            "project_owned_total_loc": project_owned,
            "tier1_pct_project_owned": t1_owned,
            "partition_sum_exact": (s1 + s2 + s3 + s4) == project_owned,
        },
        "five_strata_repo_sum": {
            "stratum5_vendored_canon_loc": s5,
            "five_strata_total_loc": five_total,
            "tier1_pct_five_strata": t1_five,
        },
        "security_scans": {
            "lean_holes_found": lean_holes,
            "c_dangerous_calls_found": c_dangerous,
            "python_forbidden_calls_found": py_forbidden,
        },
        "files_by_stratum": {k: len(v) for k, v in strata.items()},
        "strata": strata,
    }


def run_hard_negative_self_tests() -> dict[str, Any]:
    results: dict[str, bool] = {}

    # 1. anti_goodhart_vendor_excluded
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        (tmp / "lean/SQLiteCodeCert/Spec").mkdir(parents=True)
        (tmp / "lean/Vendor").mkdir(parents=True)
        (tmp / "lean/SQLiteCodeCert/Spec/SecuritySpec.lean").write_text(
            "\n".join(f"def spec{i} : Prop := True" for i in range(10)) + "\n", encoding="utf-8"
        )
        (tmp / "lean/SQLiteCodeCert/Spec/Slot1Core.lean").write_text(
            "\n".join(f"def mod{i} : Nat := {i}" for i in range(90)) + "\n", encoding="utf-8"
        )
        r_before = scan_trust_boundary(tmp, tier1_cap_pct=5.0)
        (tmp / "lean/Vendor/ConstellationCoreSingle.lean").write_text(
            "\n".join(f"def canon{i} : Nat := {i}" for i in range(500)) + "\n", encoding="utf-8"
        )
        r_after = scan_trust_boundary(tmp, tier1_cap_pct=5.0)
        results["anti_goodhart_vendor_excluded"] = (
            r_before["four_strata_project_owned"]["tier1_pct_project_owned"] == 10.0
            and r_after["four_strata_project_owned"]["tier1_pct_project_owned"] == 10.0
            and not r_after["ok"]
            and r_after["five_strata_repo_sum"]["stratum5_vendored_canon_loc"] == 500
        )

    # 2. reject_c_comment_string_literal_mask
    tricky_c = 'const char *p = "/*";\nint f(void) { return system("id"); }\n'
    results["reject_c_comment_string_literal_mask"] = "system" in scan_c_dangerous_calls(tricky_c)

    # 3. reject_lean_sorry_after_quote_char_literal
    quote_char_lean = 'def c : Char := \'"\'\ndef bad : Prop := sorry\n'
    results["reject_lean_sorry_after_quote_char_literal"] = "sorry" in scan_lean_holes(quote_char_lean)

    # 4. reject_lean_hole_after_primed_ident
    primed_lean = "theorem foo (s s' : Nat) : s = s := rfl\ntheorem evil : False := sorry\n"
    results["reject_lean_hole_after_primed_ident"] = "sorry" in scan_lean_holes(primed_lean)

    # 5. reject_lean_hole_after_string_literal
    str_lean = 'def s : String := "https://example.com -- not a comment" ++ sorry\n'
    results["reject_lean_hole_after_string_literal"] = "sorry" in scan_lean_holes(str_lean)

    # 6. reject_python_eval_after_string_literal
    py_tricky = 'msg = "# not a comment"\nx = eval("1 + 1")\n'
    results["reject_python_eval_after_string_literal"] = "eval" in scan_python_forbidden_calls(py_tricky)

    # 7. reject_silent_pass_mirage
    results["reject_silent_pass_mirage"] = (
        evaluate_reintro_verdict(0, "WITNESS_H01_LOOKASIDE_OVERFLOW", "WITNESS_H01_LOOKASIDE_OVERFLOW")
        == "FAIL_SILENT_PASS_MIRAGE"
    )

    # 8. reject_corrupt_patch_apply
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        (tmp / "target.c").write_text("int ok = 1;\n", encoding="utf-8")
        bad_patch = tmp / "bad.diff"
        bad_patch.write_text(
            "--- a/target.c\n+++ b/target.c\n@@ -1,1 +1,1 @@\n-int nonexistent = 999;\n+int ok = 0;\n",
            encoding="utf-8",
        )
        proc = subprocess.run(["git", "apply", "--check", str(bad_patch)], cwd=str(tmp), capture_output=True, text=True)
        results["reject_corrupt_patch_apply"] = proc.returncode != 0

    return {
        "ok": all(results.values()),
        "total_checks": len(results),
        "passed_checks": sum(1 for v in results.values() if v),
        "checks": results,
    }


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    subcmd = ""
    if raw_argv and raw_argv[0] in ("boundary", "self-test"):
        subcmd = raw_argv.pop(0)
    ap = argparse.ArgumentParser(description="SQLiteCodeCert Anti-Goodhart Dual-TCB Auditor")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--write", type=str, default="")
    ap.add_argument("--pretty", action="store_true")
    args = ap.parse_args(raw_argv)

    repo = Path(args.repo).resolve()
    if subcmd == "self-test":
        st = run_hard_negative_self_tests()
        b = scan_trust_boundary(repo)
        payload: dict[str, Any] = {
            "ok": bool(
                st["ok"]
                and not b["security_scans"]["lean_holes_found"]
                and not b["security_scans"]["c_dangerous_calls_found"]
                and not b["security_scans"]["python_forbidden_calls_found"]
            ),
            "self_test": st,
            "security_scans": b["security_scans"],
            "four_strata_project_owned": b["four_strata_project_owned"],
            "five_strata_repo_sum": b["five_strata_repo_sum"],
        }
    else:
        payload = scan_trust_boundary(repo)
        if args.self_test:
            st = run_hard_negative_self_tests()
            payload["self_test"] = st
            payload["ok"] = bool(payload["ok"] and st["ok"])

    out_str = json.dumps(payload, indent=2 if args.pretty else None) + "\n"
    if args.write:
        Path(args.write).write_text(out_str, encoding="utf-8", newline="\n")
    sys.stdout.write(out_str)
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
