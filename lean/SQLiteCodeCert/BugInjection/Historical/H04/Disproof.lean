/-
  SQLiteCodeCert.BugInjection.Historical.H04.Disproof — Machine-Checked Disproof (CVE-2022-35737)
-/
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.BugInjection.Historical.H04.Witness
import SQLiteCodeCert.BugInjection.Historical.H04.NonVacuity

namespace SQLiteCodeCert.BugInjection.Historical.H04

open SQLiteCodeCert.Spec

theorem buggy_not_safe : ¬ PrintfEscapeLenSafe buggyPrintfEscapeLenCheck := by
  intro hsafe
  have h := (hsafe witnessStrLen witnessNQuotes witnessMaxAlloc).1 (by decide)
  exact Bool.noConfusion (h.symm.trans witness_buggy_true)

end SQLiteCodeCert.BugInjection.Historical.H04
