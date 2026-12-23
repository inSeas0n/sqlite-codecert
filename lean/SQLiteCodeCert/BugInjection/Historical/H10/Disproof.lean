/-
  SQLiteCodeCert.BugInjection.Historical.H10.Disproof — Machine-Checked Disproof (CVE-2026-156328)
-/
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.BugInjection.Historical.H10.Witness
import SQLiteCodeCert.BugInjection.Historical.H10.NonVacuity

namespace SQLiteCodeCert.BugInjection.Historical.H10

open SQLiteCodeCert.Spec

theorem buggy_not_safe : ¬ RtreeParentDepthSafe buggyRtreeParentDepthCheck := by
  intro hsafe
  have h := (hsafe witnessTreeDepth witnessChainLen false).1 (Or.inr (by decide))
  exact Bool.noConfusion (h.symm.trans witness_buggy_true)

end SQLiteCodeCert.BugInjection.Historical.H10
