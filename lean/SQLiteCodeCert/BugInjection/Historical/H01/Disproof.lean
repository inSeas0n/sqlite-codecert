/-
  SQLiteCodeCert.BugInjection.Historical.H01.Disproof — Machine-Checked Disproof (CVE-2025-29088)
-/
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.BugInjection.Historical.H01.Witness
import SQLiteCodeCert.BugInjection.Historical.H01.NonVacuity

namespace SQLiteCodeCert.BugInjection.Historical.H01

open SQLiteCodeCert.Spec

theorem buggy_not_safe : ¬ LookasideConfigSafe buggyLookasideConfigCheck := by
  intro hsafe
  have h := (hsafe witnessSz witnessCnt false false).2 rfl rfl (by decide) (by decide)
  exact Bool.noConfusion (h.symm.trans witness_buggy_false)

end SQLiteCodeCert.BugInjection.Historical.H01
