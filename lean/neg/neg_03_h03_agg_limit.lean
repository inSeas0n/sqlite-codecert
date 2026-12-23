/-
  Negative Control (H03 / CVE-2025-6965): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the unpatched pre-fix model passes the witness condition.
-/
import SQLiteCodeCert.BugInjection.Historical.H03.Witness

open SQLiteCodeCert.BugInjection.Historical.H03

theorem neg_must_fail : buggyAggTermLimitCheck witnessNAggTerms witnessMaxColLimit = false := by decide
