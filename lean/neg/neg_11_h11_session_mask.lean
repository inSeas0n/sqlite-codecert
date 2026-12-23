/-
  Negative Control (H11 / CVE-2026-119379): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the unpatched pre-fix model passes the witness condition.
-/
import SQLiteCodeCert.BugInjection.Historical.H11.Witness

open SQLiteCodeCert.BugInjection.Historical.H11

theorem neg_must_fail : buggySessionTableHeaderMaskCheck witnessTableNCols witnessHdr2Cols true = false := by decide
