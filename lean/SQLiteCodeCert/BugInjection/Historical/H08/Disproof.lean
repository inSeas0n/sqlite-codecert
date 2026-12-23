/-
  SQLiteCodeCert.BugInjection.Historical.H08.Disproof — Machine-Checked Disproof (CVE-2026-119374)
-/
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.BugInjection.Historical.H08.Witness
import SQLiteCodeCert.BugInjection.Historical.H08.NonVacuity

namespace SQLiteCodeCert.BugInjection.Historical.H08

open SQLiteCodeCert.Spec

theorem buggy_not_safe : ¬ Fts5SecureDeleteFooterSafe buggyFts5SecureDeleteFooterCheck := by
  intro hsafe
  have h := (hsafe witnessNPg witnessDeltas).1 (by decide)
  exact Bool.noConfusion (h.symm.trans witness_buggy_true)

end SQLiteCodeCert.BugInjection.Historical.H08
