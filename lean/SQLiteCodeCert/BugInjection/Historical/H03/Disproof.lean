/-
  SQLiteCodeCert.BugInjection.Historical.H03.Disproof — Machine-Checked Disproof (CVE-2025-6965)
-/
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.BugInjection.Historical.H03.Witness
import SQLiteCodeCert.BugInjection.Historical.H03.NonVacuity

namespace SQLiteCodeCert.BugInjection.Historical.H03

open SQLiteCodeCert.Spec

theorem buggy_not_safe : ¬ AggTermLimitSafe buggyAggTermLimitCheck := by
  intro hsafe
  have h := (hsafe witnessNAggTerms witnessMaxColLimit).1 (Or.inl (by decide))
  exact Bool.noConfusion (h.symm.trans witness_buggy_true)

end SQLiteCodeCert.BugInjection.Historical.H03
