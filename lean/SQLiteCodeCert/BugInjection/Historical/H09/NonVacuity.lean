/-
  SQLiteCodeCert.BugInjection.Historical.H09.NonVacuity — Witness Divergence Proof (CVE-2026-119378)
-/
import SQLiteCodeCert.Spec.Slot3ExtLayout
import SQLiteCodeCert.BugInjection.Historical.H09.Witness

namespace SQLiteCodeCert.BugInjection.Historical.H09

open SQLiteCodeCert.Spec.Slot3ExtLayout

theorem witness_patched_false :
    rtreeNodeWriteCheck witnessPriorNodeId witnessLastInsertRowid = false := rfl

theorem witness_buggy_true :
    buggyRtreeNodeWriteCheck witnessPriorNodeId witnessLastInsertRowid = true := rfl

theorem witness_diverges :
    rtreeNodeWriteCheck witnessPriorNodeId witnessLastInsertRowid ≠
    buggyRtreeNodeWriteCheck witnessPriorNodeId witnessLastInsertRowid := by decide

end SQLiteCodeCert.BugInjection.Historical.H09
