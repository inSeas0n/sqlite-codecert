/-
  Negative Control (H02 / CVE-2025-3277): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the unpatched pre-fix model passes the witness condition.
-/
import SQLiteCodeCert.BugInjection.Historical.H02.Witness

open SQLiteCodeCert.BugInjection.Historical.H02

theorem neg_must_fail : buggyConcatWsLenCheck witnessNNotNull witnessNSep witnessArgLen witnessMaxLen = false := by decide
