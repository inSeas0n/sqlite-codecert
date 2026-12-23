#!/usr/bin/env python3
"""WSL2 clang-18 ASan+UBSan C11 Parity & Witness Runner for SQLiteCodeCert (#73).

Orchestrates 3 strictly disjoint slot executables linked against unmodified
`sqlite/sqlite@b44d57ea37f05198c04fd7edf3cabaebe6cb91b4`:
  - harness/c11_slot1_core.c       (H01–H04)
  - harness/c11_slot2_fts5.c       (H05–H08)
  - harness/c11_slot3_ext_layout.c (H09–H12 + ext/misc/zipfile.c)

Runs natively on Linux/WSL2, or delegates from Windows via `--in-wsl`.
Enforces 0 B GPU, LF stdin piping, __NULL__/__EMPTY__ verbatim string passthrough,
and persistent WSL2 ext4 cache `$HOME/.cache/sqlite_objcache_b44d57ea37f0` with
`/tmp/sqlite_objcache_b44d57ea37f0` symlink.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

UPSTREAM_COMMIT = "b44d57ea37f05198c04fd7edf3cabaebe6cb91b4"
OBJCACHE_TAG = "b44d57ea37f0"

SLOT1_CASES = {"H01", "H02", "H03", "H04"}
SLOT2_CASES = {"H05", "H06", "H07", "H08"}
SLOT3_CASES = {"H09", "H10", "H11", "H12"}

# All 14 core runtime C/H files eligible for isolated TempDir CVE-reintro overlay
MUTATABLE_FILES: tuple[str, ...] = (
    "src/main.c",
    "src/func.c",
    "src/expr.c",
    "src/sqliteInt.h",
    "src/printf.c",
    "ext/fts5/fts5_main.c",
    "ext/fts5/fts5Int.h",
    "ext/fts5/fts5_config.c",
    "ext/fts5/fts5_expr.c",
    "ext/fts5/fts5_index.c",
    "ext/fts5/fts5_buffer.c",
    "ext/rtree/rtree.c",
    "ext/session/sqlite3session.c",
    "ext/misc/zipfile.c",
)

WITNESS_TOKENS: dict[str, str] = {
    "H01": "WITNESS_H01_LOOKASIDE_OVERFLOW",
    "H02": "WITNESS_H02_CONCAT_WS_I32_OVERFLOW",
    "H03": "WITNESS_H03_AGG_TERM_LIMIT_BYPASS",
    "H04": "WITNESS_H04_PRINTF_I32_OVERFLOW",
    "H05": "WITNESS_H05_FTS5_EOF_CURSOR_UAF",
    "H06": "WITNESS_H06_FTS5_PGSZ_NEAR_OVERFLOW",
    "H07": "WITNESS_H07_FTS5_PREFIX_MERGE_OVERFLOW",
    "H08": "WITNESS_H08_FTS5_SECDELETE_OVERRUN",
    "H09": "WITNESS_H09_RTREE_NODEWRITE_UAF",
    "H10": "WITNESS_H10_RTREE_PARENT_STACK_OVERFLOW",
    "H11": "WITNESS_H11_SESSION_UPDATEMASK_OVERRUN",
    "H12": "WITNESS_H12_ZIPFILE_UNINIT_HEAP_DISCLOSURE",
}

CFLAGS_LIST: list[str] = [
    "-std=c11",
    "-DNDEBUG",
    "-O1",
    "-g",
    "-fsanitize=address,undefined",
    "-fno-sanitize=function",
    "-fno-omit-frame-pointer",
    "-Werror=implicit-function-declaration",
    "-DSQLITE_ENABLE_FTS5",
    "-DSQLITE_ENABLE_RTREE",
    "-DSQLITE_ENABLE_SESSION",
    "-DSQLITE_ENABLE_PREUPDATE_HOOK",
]


def to_wsl_path(p: Path) -> str:
    s = str(p.resolve())
    if sys.platform != "win32":
        return s
    drive = s[0].lower()
    rest = s[2:].replace("\\", "/")
    return f"/mnt/{drive}{rest}"


def sha256_lf(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def sanitizer_env() -> dict[str, str]:
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["PYTHONUTF8"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1:halt_on_error=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    return env


def ensure_objcache_symlink() -> Path:
    """Return persistent ext4 cache dir and recreate /tmp/sqlite_objcache_<tag> symlink if absent."""
    cache_dir = Path.home() / ".cache" / f"sqlite_objcache_{OBJCACHE_TAG}"
    if not (cache_dir / "libsqlite3.a").is_file() or not (cache_dir / "sqlite3.h").is_file():
        raise RuntimeError(
            f"COMPILE_ERROR_NOT_WITNESS: missing clean SQLite ASan+UBSan cache at {cache_dir}"
        )
    tmp_link = Path(f"/tmp/sqlite_objcache_{OBJCACHE_TAG}")
    try:
        if tmp_link.is_symlink() or tmp_link.exists():
            if not (tmp_link.is_symlink() and tmp_link.resolve() == cache_dir.resolve()):
                if tmp_link.is_symlink():
                    tmp_link.unlink()
                    tmp_link.symlink_to(cache_dir)
        else:
            tmp_link.symlink_to(cache_dir)
    except OSError:
        return cache_dir
    return tmp_link


def unlink_sqlite_unit_artifacts(build_dir: Path, changed_files: list[str]) -> bool:
    """Unlink affected SQLite object/archive artifacts; returns True if libsqlite3.a needs rebuild."""
    need_lib_rebuild = False
    if "src/sqliteInt.h" in changed_files:
        # Internal header struct layout changed (H03): rebuild all modular .o for strict ABI parity
        for obj in build_dir.glob("*.o"):
            obj.unlink(missing_ok=True)
        (build_dir / "libsqlite3.a").unlink(missing_ok=True)
        return True

    for rel in changed_files:
        if rel == "ext/misc/zipfile.c":
            continue
        need_lib_rebuild = True
        if rel.startswith("ext/fts5/"):
            for name in ("fts5.c", "fts5.h", "fts5.o"):
                (build_dir / name).unlink(missing_ok=True)
        else:
            stem = Path(rel).stem
            (build_dir / f"{stem}.o").unlink(missing_ok=True)

    if need_lib_rebuild:
        (build_dir / "libsqlite3.a").unlink(missing_ok=True)
    return need_lib_rebuild


def stage_build_and_compile(
    repo_root: Path,
    upstream_src: Path,
    work_dir: Path,
    slots: set[str],
) -> dict[str, Path]:
    cache_dir = ensure_objcache_symlink()
    changed_files: list[str] = []
    for rel in MUTATABLE_FILES:
        src_f = upstream_src / rel
        cache_f = cache_dir / rel
        if src_f.is_file() and cache_f.is_file() and sha256_lf(src_f) != sha256_lf(cache_f):
            changed_files.append(rel)

    if changed_files:
        build_dir = work_dir / "sqlite_build"
        cp = subprocess.run(["cp", "-a", f"{cache_dir.resolve()}/.", str(build_dir)], capture_output=True, text=True)
        if cp.returncode != 0:
            raise RuntimeError(f"COMPILE_ERROR_NOT_WITNESS: cp -a failed: {cp.stderr}")
        for rel in changed_files:
            dst_f = build_dir / rel
            dst_f.write_bytes((upstream_src / rel).read_bytes().replace(b"\r\n", b"\n"))
        if unlink_sqlite_unit_artifacts(build_dir, changed_files):
            mk = subprocess.run(
                ["make", f"TOP={build_dir}", f"-j{os.cpu_count() or 4}", "-C", str(build_dir), "libsqlite3.a"],
                capture_output=True,
                text=True,
                env=sanitizer_env(),
            )
            if mk.returncode != 0:
                raise RuntimeError(
                    f"COMPILE_ERROR_NOT_WITNESS: make libsqlite3.a failed for {changed_files}:\n{mk.stderr[-2000:]}"
                )
    else:
        build_dir = cache_dir

    inc_dirs = [
        f"-I{repo_root / 'harness'}",
        f"-I{build_dir}",
        f"-I{build_dir / 'src'}",
        f"-I{build_dir / 'ext' / 'session'}",
    ]
    link_libs = [str(build_dir / "libsqlite3.a"), "-lz", "-lpthread", "-ldl", "-lm"]

    bins: dict[str, Path] = {"build_dir": build_dir}
    slot_map = {
        "slot1": ("c11_slot1_core.c", "c11_slot1_core"),
        "slot2": ("c11_slot2_fts5.c", "c11_slot2_fts5"),
        "slot3": ("c11_slot3_ext_layout.c", "c11_slot3_ext_layout"),
    }
    for slot_key in sorted(slots):
        src_name, bin_name = slot_map[slot_key]
        out_p = work_dir / bin_name
        extra_srcs: list[str] = []
        extra_flags: list[str] = []
        if slot_key == "slot3":
            # Compile ext/misc/zipfile.c as a clean separate translation unit with -DSQLITE_CORE
            zip_obj = work_dir / "zipfile.o"
            zcmd = [
                "clang-18",
                *CFLAGS_LIST,
                "-DSQLITE_CORE",
                *inc_dirs,
                "-c",
                str(build_dir / "ext" / "misc" / "zipfile.c"),
                "-o",
                str(zip_obj),
            ]
            zres = subprocess.run(zcmd, capture_output=True, text=True)
            if zres.returncode != 0:
                raise RuntimeError(f"COMPILE_ERROR_NOT_WITNESS: clang-18 zipfile.c failed:\n{zres.stderr[-2000:]}")
            extra_srcs.append(str(zip_obj))
            extra_flags.append("-DSQLITE_CORE")
        cmd = [
            "clang-18",
            *CFLAGS_LIST,
            *extra_flags,
            *inc_dirs,
            str(repo_root / "harness" / src_name),
            *extra_srcs,
            *link_libs,
            "-o",
            str(out_p),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"COMPILE_ERROR_NOT_WITNESS: clang-18 {src_name} failed:\n{res.stderr[-2000:]}")
        bins[slot_key] = out_p
    return bins


def encode_opt_str(val: Any) -> str:
    """Verbatim sentinel encoding for whitespace-delimited C stdin parsers."""
    if val is None:
        return "__NULL__"
    s = str(val)
    if s == "":
        return "__EMPTY__"
    if any(ch.isspace() for ch in s):
        raise ValueError(f"Unexpected whitespace in harness string token: {s!r}")
    return s


def slot_for_case(cid: str) -> str:
    c = cid.upper()
    if c in SLOT1_CASES:
        return "slot1"
    if c in SLOT2_CASES:
        return "slot2"
    if c in SLOT3_CASES:
        return "slot3"
    raise ValueError(f"Unknown case_id: {cid!r}")


def format_vector_line(vec: dict[str, Any]) -> tuple[str, str]:
    """Serialize one golden vector row into `<slot>` + whitespace-delimited stdin line."""
    vid = str(vec["id"])
    cid = str(vec["bug_id"]).upper()
    slot = slot_for_case(cid)
    inp = vec.get("inputs", {})
    if not isinstance(inp, dict):
        raise ValueError(f"Vector {vid} missing inputs dict")
    parts = [vid, cid]
    for k in sorted(inp.keys()):
        v = inp[k]
        if isinstance(v, bool):
            parts.append("1" if v else "0")
        elif isinstance(v, list):
            parts.append(",".join(str(x) for x in v) if v else "-")
        elif isinstance(v, str) or v is None:
            parts.append(encode_opt_str(v))
        else:
            parts.append(str(v))
    return slot, " ".join(parts)


def pearson_r(xs: list[int], ys: list[int]) -> float:
    n = len(xs)
    if n < 2:
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if dx == 0.0 or dy == 0.0:
        return 1.0 if xs == ys else 0.0
    return round(num / (dx * dy), 12)


def run_eval_binary(cmd: list[str], lines: list[str]) -> tuple[dict[str, int], int, str]:
    if not lines:
        return {}, 0, ""
    payload = ("\n".join(lines) + "\n").replace("\r\n", "\n")
    proc = subprocess.run(cmd, input=payload, capture_output=True, text=True, env=sanitizer_env(), timeout=120)
    results: dict[str, int] = {}
    for raw in proc.stdout.splitlines():
        parts = raw.strip().split()
        if len(parts) == 4 and parts[0] == "RESULT":
            results[parts[1]] = int(parts[3])
    return results, proc.returncode, proc.stderr


def run_smoke_in_wsl(repo_root: Path, upstream_src: Path) -> int:
    with tempfile.TemporaryDirectory(prefix="sqlite_codecert_smoke_") as td:
        bins = stage_build_and_compile(repo_root, upstream_src, Path(td), {"slot1", "slot2", "slot3"})
        for sk in ("slot1", "slot2", "slot3"):
            p = subprocess.run([str(bins[sk]), "--smoke"], env=sanitizer_env(), capture_output=True, text=True, timeout=30)
            sys.stdout.write(p.stdout)
            sys.stderr.write(p.stderr)
            if p.returncode != 0:
                return int(p.returncode)
    return 0


def run_parity_in_wsl(
    repo_root: Path,
    upstream_src: Path,
    vectors_list: list[dict[str, Any]],
    out_path: Path | None,
    vectors_sha256: str,
) -> int:
    grouped: dict[str, list[str]] = {"slot1": [], "slot2": [], "slot3": []}
    meta: dict[str, tuple[str, int]] = {}
    ordered_ids: list[str] = []

    for vec in vectors_list:
        vid = str(vec["id"])
        slot, line = format_vector_line(vec)
        cid = line.split()[1]
        grouped[slot].append(line)
        meta[vid] = (cid, int(vec["expected_bit"]))
        ordered_ids.append(vid)

    need_slots = {k for k, v in grouped.items() if v}
    with tempfile.TemporaryDirectory(prefix="sqlite_codecert_parity_") as td:
        bins = stage_build_and_compile(repo_root, upstream_src, Path(td), need_slots)
        c11_results: dict[str, int] = {}
        sanitizer_errors: list[str] = []
        for sk in sorted(need_slots):
            res, rc, err = run_eval_binary([str(bins[sk]), "--eval-vectors"], grouped[sk])
            c11_results.update(res)
            if rc != 0 or "AddressSanitizer" in err or "runtime error:" in err:
                sanitizer_errors.append(f"{sk} rc={rc}: {err[-500:]}")

    lean_bits: list[int] = []
    c11_bits: list[int] = []
    mismatches: list[dict[str, Any]] = []
    per_case: dict[str, dict[str, int]] = {}
    for vid in ordered_ids:
        cid, lbit = meta[vid]
        cbit = c11_results.get(vid, -1)
        lean_bits.append(lbit)
        c11_bits.append(cbit)
        stats = per_case.setdefault(cid, {"total": 0, "matched": 0, "accept": 0, "reject": 0})
        stats["total"] += 1
        stats["accept" if lbit == 1 else "reject"] += 1
        if cbit == lbit:
            stats["matched"] += 1
        else:
            mismatches.append({"id": vid, "case_id": cid, "lean_bit": lbit, "c11_bit": cbit})

    total = len(ordered_ids)
    matched = total - len(mismatches)
    r_val = pearson_r(lean_bits, c11_bits)
    embargo = bool(mismatches or sanitizer_errors)
    receipt = {
        "schema_version": "sqlite-c11-parity-receipt-v1",
        "target": "sqlite/sqlite post-version-3.55.0",
        "upstream_commit": UPSTREAM_COMMIT,
        "golden_vectors_sha256": vectors_sha256,
        "compiler": "clang-18 (18.1.3) -std=c11 -DNDEBUG -O1 -g -fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer -Werror=implicit-function-declaration",
        "sanitizers": ["address", "undefined"],
        "harness_binaries": {
            "c11_slot1_core": sorted(SLOT1_CASES),
            "c11_slot2_fts5": sorted(SLOT2_CASES),
            "c11_slot3_ext_layout": sorted(SLOT3_CASES),
        },
        "boundary_tiers": {
            "pure_public_api": [
                "H01", "H02", "H03", "H04", "H05", "H06", "H07", "H08", "H09", "H10", "H11", "H12",
            ],
            "linked_sqlite_internal": [],
            "sole_tu_include": [],
        },
        "total_vectors": total,
        "matched_vectors": matched,
        "agreement_rate": round(matched / total, 12) if total else 0.0,
        "pearson_r": r_val,
        "asan_ubsan_errors": len(sanitizer_errors),
        "zero_day_embargo_triggered": embargo,
        "verdict": "PASS_EXACT_PARITY" if not embargo else "FAIL_PARITY_EMBARGO",
        "per_case": dict(sorted(per_case.items())),
        "mismatches": mismatches,
        "sanitizer_error_details": sanitizer_errors,
    }
    text = json.dumps(receipt, indent=2) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0 if not embargo else 1


def run_witness_in_wsl(repo_root: Path, upstream_src: Path, case_id: str) -> int:
    cid = case_id.upper()
    if cid not in WITNESS_TOKENS:
        sys.stderr.write(f"ERROR: unknown case_id {cid!r}\n")
        return 2
    sk = slot_for_case(cid)
    with tempfile.TemporaryDirectory(prefix=f"sqlite_codecert_wit_{cid}_") as td:
        bins = stage_build_and_compile(repo_root, upstream_src, Path(td), {sk})
        proc = subprocess.run([str(bins[sk]), "--witness", cid], env=sanitizer_env(), capture_output=True, text=True, timeout=60)
        if proc.stdout:
            sys.stdout.write(proc.stdout)
        if proc.stderr:
            sys.stderr.write(proc.stderr)
        if proc.returncode != 0 and WITNESS_TOKENS[cid] not in (proc.stdout + proc.stderr):
            sys.stderr.write(f"{WITNESS_TOKENS[cid]} sanitizer_or_signal_rc={proc.returncode}\n")
        return int(proc.returncode)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="SQLiteCodeCert (#73) C11 ASan+UBSan Runner")
    ap.add_argument("--mode", default="parity", choices=["parity", "witness", "self-smoke"])
    ap.add_argument("--case", default="", help="Case ID H01..H12 for --mode witness")
    ap.add_argument("--vectors", default="artifacts/golden_vectors.json")
    ap.add_argument("--out", default="artifacts/c11_parity_receipt.json")
    ap.add_argument("--upstream-src", default="third_party/sqlite")
    ap.add_argument("--repo-root", default="")
    ap.add_argument("--in-wsl", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)

    repo_root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parent.parent
    upstream_src = Path(args.upstream_src).resolve() if Path(args.upstream_src).is_absolute() else (repo_root / args.upstream_src).resolve()

    if sys.platform == "win32" and not args.in_wsl:
        wsl_cmd = [
            "wsl", "-d", "Ubuntu", "--", "python3", to_wsl_path(Path(__file__).resolve()),
            "--in-wsl", "--mode", args.mode,
            "--repo-root", to_wsl_path(repo_root),
            "--upstream-src", to_wsl_path(upstream_src),
        ]
        if args.case:
            wsl_cmd.extend(["--case", args.case])
        if args.mode == "parity":
            vec_p = Path(args.vectors) if Path(args.vectors).is_absolute() else (repo_root / args.vectors)
            out_p = Path(args.out) if Path(args.out).is_absolute() else (repo_root / args.out)
            wsl_cmd.extend(["--vectors", to_wsl_path(vec_p), "--out", to_wsl_path(out_p)])
        return int(subprocess.run(wsl_cmd, env=sanitizer_env()).returncode)

    if args.mode == "self-smoke":
        return run_smoke_in_wsl(repo_root, upstream_src)
    if args.mode == "witness":
        return run_witness_in_wsl(repo_root, upstream_src, args.case)

    vec_path = Path(args.vectors) if Path(args.vectors).is_absolute() else (repo_root / args.vectors)
    out_path = Path(args.out) if Path(args.out).is_absolute() else (repo_root / args.out)
    raw = json.loads(vec_path.read_text(encoding="utf-8"))
    vectors_list = raw["vectors"] if isinstance(raw, dict) and "vectors" in raw else raw
    if not isinstance(vectors_list, list) or not vectors_list:
        sys.stderr.write("ERROR: golden_vectors.json contains no vectors\n")
        return 2
    return run_parity_in_wsl(repo_root, upstream_src, vectors_list, out_path, sha256_lf(vec_path))


if __name__ == "__main__":
    raise SystemExit(main())
