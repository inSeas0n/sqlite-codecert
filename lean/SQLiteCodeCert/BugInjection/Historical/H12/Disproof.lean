/-
  SQLiteCodeCert.BugInjection.Historical.H12.Disproof — Machine-Checked Disproof (CVE-2025-70873)
-/
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.BugInjection.Historical.H12.Witness
import SQLiteCodeCert.BugInjection.Historical.H12.NonVacuity

namespace SQLiteCodeCert.BugInjection.Historical.H12

open SQLiteCodeCert.Spec

theorem buggy_not_safe : ¬ ZipfileInflateLenSafe buggyZipfileInflateLen := by
  intro hsafe
  have h := (hsafe witnessDeclaredOut witnessActualOut true).2 rfl (by decide)
  have hEq : some witnessDeclaredOut = some witnessActualOut := witness_buggy_leaks.symm.trans h
  exact (by decide : witnessDeclaredOut ≠ witnessActualOut) (Option.some.inj hEq)

end SQLiteCodeCert.BugInjection.Historical.H12
