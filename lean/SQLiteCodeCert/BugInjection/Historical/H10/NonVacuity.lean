/-
  SQLiteCodeCert.BugInjection.Historical.H10.NonVacuity — Witness Divergence Proof (CVE-2026-156328)
-/
import SQLiteCodeCert.Spec.Slot3ExtLayout
import SQLiteCodeCert.BugInjection.Historical.H10.Witness

namespace SQLiteCodeCert.BugInjection.Historical.H10

open SQLiteCodeCert.Spec.Slot3ExtLayout

theorem witness_patched_false :
    rtreeParentDepthCheck witnessTreeDepth witnessChainLen false = false := rfl

theorem witness_buggy_true :
    buggyRtreeParentDepthCheck witnessTreeDepth witnessChainLen false = true := rfl

theorem witness_diverges :
    rtreeParentDepthCheck witnessTreeDepth witnessChainLen false ≠
    buggyRtreeParentDepthCheck witnessTreeDepth witnessChainLen false := by decide

end SQLiteCodeCert.BugInjection.Historical.H10
