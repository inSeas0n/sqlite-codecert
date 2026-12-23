/-
  SQLiteCodeCert.BugInjection.Historical.H02.NonVacuity — Witness Divergence Proof (CVE-2025-3277)
-/
import SQLiteCodeCert.Spec.Slot1Core
import SQLiteCodeCert.BugInjection.Historical.H02.Witness

namespace SQLiteCodeCert.BugInjection.Historical.H02

open SQLiteCodeCert.Spec.Slot1Core

theorem witness_patched_false :
    concatWsLenCheck witnessNNotNull witnessNSep witnessArgLen witnessMaxLen = false := rfl

theorem witness_buggy_true :
    buggyConcatWsLenCheck witnessNNotNull witnessNSep witnessArgLen witnessMaxLen = true := rfl

theorem witness_diverges :
    concatWsLenCheck witnessNNotNull witnessNSep witnessArgLen witnessMaxLen ≠
    buggyConcatWsLenCheck witnessNNotNull witnessNSep witnessArgLen witnessMaxLen := by decide

end SQLiteCodeCert.BugInjection.Historical.H02
