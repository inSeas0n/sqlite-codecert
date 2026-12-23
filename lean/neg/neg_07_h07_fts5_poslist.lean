/-
  Negative Control (H07 / CVE-2026-154740): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the unpatched pre-fix model passes the witness condition.
-/
import SQLiteCodeCert.BugInjection.Historical.H07.Witness

open SQLiteCodeCert.BugInjection.Historical.H07

theorem neg_must_fail : buggyFts5PoslistNextCheck witnessPoslistLen witnessCursorAfterCol witnessPosVal = false := by decide
