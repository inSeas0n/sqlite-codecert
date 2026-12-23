/-
  SQLiteCodeCert.BugInjection.Historical.H04.NonVacuity — Witness Divergence Proof (CVE-2022-35737)
-/
import SQLiteCodeCert.Spec.Slot1Core
import SQLiteCodeCert.BugInjection.Historical.H04.Witness

namespace SQLiteCodeCert.BugInjection.Historical.H04

open SQLiteCodeCert.Spec.Slot1Core

theorem witness_patched_false :
    printfEscapeLenCheck witnessStrLen witnessNQuotes witnessMaxAlloc = false := rfl

theorem witness_buggy_true :
    buggyPrintfEscapeLenCheck witnessStrLen witnessNQuotes witnessMaxAlloc = true := rfl

theorem witness_diverges :
    printfEscapeLenCheck witnessStrLen witnessNQuotes witnessMaxAlloc ≠
    buggyPrintfEscapeLenCheck witnessStrLen witnessNQuotes witnessMaxAlloc := by decide

end SQLiteCodeCert.BugInjection.Historical.H04
