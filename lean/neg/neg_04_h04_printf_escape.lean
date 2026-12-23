/-
  Negative Control (H04 / CVE-2022-35737): MUST FAIL kernel type-checking (exit code 1).
  Attempts to falsely prove the unpatched pre-fix model passes the witness condition.
-/
import SQLiteCodeCert.BugInjection.Historical.H04.Witness

open SQLiteCodeCert.BugInjection.Historical.H04

theorem neg_must_fail : buggyPrintfEscapeLenCheck witnessStrLen witnessNQuotes witnessMaxAlloc = false := by decide
