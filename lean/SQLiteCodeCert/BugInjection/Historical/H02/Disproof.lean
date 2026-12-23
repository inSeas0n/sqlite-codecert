/-
  SQLiteCodeCert.BugInjection.Historical.H02.Disproof — Machine-Checked Disproof (CVE-2025-3277)
-/
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.BugInjection.Historical.H02.Witness
import SQLiteCodeCert.BugInjection.Historical.H02.NonVacuity

namespace SQLiteCodeCert.BugInjection.Historical.H02

open SQLiteCodeCert.Spec

theorem buggy_not_safe : ¬ ConcatWsLenSafe buggyConcatWsLenCheck := by
  intro hsafe
  have h := (hsafe witnessNNotNull witnessNSep witnessArgLen witnessMaxLen).2.2.2 (by decide) (by decide)
  exact Bool.noConfusion (h.symm.trans witness_buggy_true)

end SQLiteCodeCert.BugInjection.Historical.H02
