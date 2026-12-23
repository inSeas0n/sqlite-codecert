/-
  Negative Control (H10 / CVE-2026-156328): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the unpatched pre-fix model passes the witness condition.
-/
import SQLiteCodeCert.BugInjection.Historical.H10.Witness

open SQLiteCodeCert.BugInjection.Historical.H10

theorem neg_must_fail : buggyRtreeParentDepthCheck witnessTreeDepth witnessChainLen false = false := by decide
