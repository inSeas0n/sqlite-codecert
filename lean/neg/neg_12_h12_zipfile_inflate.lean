/-
  Negative Control (H12 / CVE-2025-70873): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the unpatched pre-fix model passes the witness condition.
-/
import SQLiteCodeCert.BugInjection.Historical.H12.Witness

open SQLiteCodeCert.BugInjection.Historical.H12

theorem neg_must_fail : buggyZipfileInflateLen witnessDeclaredOut witnessActualOut true = some witnessActualOut := by decide
