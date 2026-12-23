/-
  Negative Control (H06 / CVE-2026-154739): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the unpatched pre-fix model passes the witness condition.
-/
import SQLiteCodeCert.BugInjection.Historical.H06.Witness

open SQLiteCodeCert.BugInjection.Historical.H06

theorem neg_must_fail : buggyFts5LeafPgszPadCheck witnessReqPgsz witnessLeafExtra = true := by decide
