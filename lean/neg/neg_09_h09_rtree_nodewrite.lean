/-
  Negative Control (H09 / CVE-2026-119378): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the unpatched pre-fix model passes the witness condition.
-/
import SQLiteCodeCert.BugInjection.Historical.H09.Witness

open SQLiteCodeCert.BugInjection.Historical.H09

theorem neg_must_fail : buggyRtreeNodeWriteCheck witnessPriorNodeId witnessLastInsertRowid = false := by decide
