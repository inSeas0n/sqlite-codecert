/-
  SQLiteCodeCert.BugInjection.Historical.H09.Disproof — Machine-Checked Disproof (CVE-2026-119378)
-/
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.BugInjection.Historical.H09.Witness
import SQLiteCodeCert.BugInjection.Historical.H09.NonVacuity

namespace SQLiteCodeCert.BugInjection.Historical.H09

open SQLiteCodeCert.Spec

theorem buggy_not_safe : ¬ RtreeNodeWriteSafe buggyRtreeNodeWriteCheck := by
  intro hsafe
  have h := (hsafe witnessPriorNodeId witnessLastInsertRowid).1 rfl rfl
  exact Bool.noConfusion (h.symm.trans witness_buggy_true)

end SQLiteCodeCert.BugInjection.Historical.H09
