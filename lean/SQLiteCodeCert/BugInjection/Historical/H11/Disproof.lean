/-
  SQLiteCodeCert.BugInjection.Historical.H11.Disproof — Machine-Checked Disproof (CVE-2026-119379)
-/
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.BugInjection.Historical.H11.Witness
import SQLiteCodeCert.BugInjection.Historical.H11.NonVacuity

namespace SQLiteCodeCert.BugInjection.Historical.H11

open SQLiteCodeCert.Spec

theorem buggy_not_safe : ¬ SessionTableHeaderMaskSafe buggySessionTableHeaderMaskCheck := by
  intro hsafe
  have h := (hsafe witnessTableNCols witnessHdr2Cols true).1 (Or.inr (by decide))
  exact Bool.noConfusion (h.symm.trans witness_buggy_true)

end SQLiteCodeCert.BugInjection.Historical.H11
