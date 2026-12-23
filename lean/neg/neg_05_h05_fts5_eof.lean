/-
  Negative Control (H05 / CVE-2026-152923): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the unpatched pre-fix model passes the witness condition.
-/
import SQLiteCodeCert.BugInjection.Historical.H05.Witness

open SQLiteCodeCert.BugInjection.Historical.H05

theorem neg_must_fail : buggyFts5AuxCursorCheck true witnessPlanKind true = false := by decide
