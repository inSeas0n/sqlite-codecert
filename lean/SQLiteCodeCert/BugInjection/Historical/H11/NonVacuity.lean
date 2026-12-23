/-
  SQLiteCodeCert.BugInjection.Historical.H11.NonVacuity — Witness Divergence Proof (CVE-2026-119379)
-/
import SQLiteCodeCert.Spec.Slot3ExtLayout
import SQLiteCodeCert.BugInjection.Historical.H11.Witness

namespace SQLiteCodeCert.BugInjection.Historical.H11

open SQLiteCodeCert.Spec.Slot3ExtLayout

theorem witness_patched_false :
    sessionTableHeaderMaskCheck witnessTableNCols witnessHdr2Cols true = false := rfl

theorem witness_buggy_true :
    buggySessionTableHeaderMaskCheck witnessTableNCols witnessHdr2Cols true = true := rfl

theorem witness_diverges :
    sessionTableHeaderMaskCheck witnessTableNCols witnessHdr2Cols true ≠
    buggySessionTableHeaderMaskCheck witnessTableNCols witnessHdr2Cols true := by decide

end SQLiteCodeCert.BugInjection.Historical.H11
