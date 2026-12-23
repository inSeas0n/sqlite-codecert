/-
  SQLiteCodeCert.BugInjection.Historical.H03.NonVacuity — Witness Divergence Proof (CVE-2025-6965)
-/
import SQLiteCodeCert.Spec.Slot1Core
import SQLiteCodeCert.BugInjection.Historical.H03.Witness

namespace SQLiteCodeCert.BugInjection.Historical.H03

open SQLiteCodeCert.Spec.Slot1Core

theorem witness_patched_false :
    aggTermLimitCheck witnessNAggTerms witnessMaxColLimit = false := rfl

theorem witness_buggy_true :
    buggyAggTermLimitCheck witnessNAggTerms witnessMaxColLimit = true := rfl

theorem witness_diverges :
    aggTermLimitCheck witnessNAggTerms witnessMaxColLimit ≠
    buggyAggTermLimitCheck witnessNAggTerms witnessMaxColLimit := by decide

end SQLiteCodeCert.BugInjection.Historical.H03
