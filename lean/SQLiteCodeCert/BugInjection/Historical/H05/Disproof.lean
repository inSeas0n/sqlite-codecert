/-
  SQLiteCodeCert.BugInjection.Historical.H05.Disproof — Machine-Checked Disproof (CVE-2026-152923)
-/
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.BugInjection.Historical.H05.Witness
import SQLiteCodeCert.BugInjection.Historical.H05.NonVacuity

namespace SQLiteCodeCert.BugInjection.Historical.H05

open SQLiteCodeCert.Spec

theorem buggy_not_safe : ¬ Fts5AuxCursorSafe buggyFts5AuxCursorCheck := by
  intro hsafe
  have h := (hsafe true witnessPlanKind true).1 (Or.inr (Or.inr (Or.inr rfl)))
  exact Bool.noConfusion (h.symm.trans witness_buggy_true)

end SQLiteCodeCert.BugInjection.Historical.H05
