/-
  SQLiteCodeCert.BugInjection.Historical.H07.Disproof — Machine-Checked Disproof (CVE-2026-154740)
-/
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.BugInjection.Historical.H07.Witness
import SQLiteCodeCert.BugInjection.Historical.H07.NonVacuity

namespace SQLiteCodeCert.BugInjection.Historical.H07

open SQLiteCodeCert.Spec

theorem buggy_not_safe : ¬ Fts5PoslistNextSafe buggyFts5PoslistNextCheck := by
  intro hsafe
  have h := (hsafe witnessPoslistLen witnessCursorAfterCol witnessPosVal).1 (Or.inr (by decide))
  exact Bool.noConfusion (h.symm.trans witness_buggy_true)

end SQLiteCodeCert.BugInjection.Historical.H07
