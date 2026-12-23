/-
  Negative Control (H08 / CVE-2026-119374): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the unpatched pre-fix model passes the witness condition.
-/
import SQLiteCodeCert.BugInjection.Historical.H08.Witness

open SQLiteCodeCert.BugInjection.Historical.H08

theorem neg_must_fail : buggyFts5SecureDeleteFooterCheck witnessNPg witnessDeltas = false := by decide
