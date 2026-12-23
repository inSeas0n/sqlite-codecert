# Security Policy & Coordinated Disclosure (`SQLiteCodeCert`)

## Scope of Verification

`SQLiteCodeCert` formally verifies **already-patched historical advisories** in the pinned upstream
commit **`sqlite/sqlite` `post-version-3.55.0`** (commit `b44d57ea37f05198c04fd7edf3cabaebe6cb91b4`,
`2026-12-22T16:59:28Z`, Public Domain / blessing) across `12` core C11 advisories (`H01`–`H12`) and
`4` disjoint benchmark seeds (`S1`–`S4`).

- No zero-day exploits, weaponized payloads, or unpatched denial-of-service scripts are shipped in
  this repository.
- All historical bug-reintroduction diffs under `patches/` revert already-patched CVEs exclusively
  inside ephemeral `TemporaryDirectory()` copies during local audit verification
  (`live_repo_unchanged == true`).

## Upstream SQLite Vulnerability Disclosure Policy

If any verification run or downstream user ever encounters a previously undisclosed security defect
in `sqlite/sqlite`:

1. **Follow the SQLite Vulnerability & CVE Policy verbatim:**
   - Official SQLite vulnerabilities & CVE policy: <https://sqlite.org/cves.html>
   - Official SQLite forum & reporting channel: <https://sqlite.org/forum/forummain>
2. **Submit only human-verified, minimal root-cause reports:** Never submit unverified scanner
   output, crash payloads, or automated speculation.
3. **Defensive Auto-Embargo Policy (W6):** If local live audit (`scripts/audit_live_sqlite.py`) or
   parity verification (`harness/c11_parity_runner.py`) against clean `sqlite/sqlite@b44d57ea`
   detects any unexpected sanitizer error or invariant breach (`auto_embargo_latched == true` or
   `zero_day_embargo_triggered == true`), this project immediately halts public export (`hf_n == 0`,
   `remotes == 0`, zero `git push`) and retains only a benign static witness and minimal remediation
   diff locally pending coordinated upstream disclosure.

## Reporting Issues in `SQLiteCodeCert` Itself

For bugs, soundness issues, or TCB discrepancies in `SQLiteCodeCert`'s Lean 4 proofs, C11
harnesses, or audit scripts, contact **Jordan D. Endres** (`jdendres93@gmail.com`).

---

*Independent personal research by Jordan D. Endres (`Independent Researcher`, Madison, WI; ORCID
`0009-0007-1081-324X`). Not affiliated with, endorsed by, or sponsored by Hwaci / the SQLite
Development Team, Google LLC, Google DeepMind, Alphabet Inc., Springer Nature / Nature Portfolio,
or Kaggle.*
