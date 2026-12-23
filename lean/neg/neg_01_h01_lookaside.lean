/-
  Negative Control (H01 / CVE-2025-29088): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the unpatched pre-fix model passes the witness condition.
-/
import SQLiteCodeCert.BugInjection.Historical.H01.Witness

open SQLiteCodeCert.BugInjection.Historical.H01

theorem neg_must_fail : buggyLookasideConfigCheck witnessSz witnessCnt false false = true := by decide
