/-
  SQLiteCodeCert.BugInjection.Historical.H12.NonVacuity — Witness Divergence Proof (CVE-2025-70873)
-/
import SQLiteCodeCert.Spec.Slot3ExtLayout
import SQLiteCodeCert.BugInjection.Historical.H12.Witness

namespace SQLiteCodeCert.BugInjection.Historical.H12

open SQLiteCodeCert.Spec.Slot3ExtLayout

theorem witness_patched_exact :
    zipfileInflateLen witnessDeclaredOut witnessActualOut true = some witnessActualOut := rfl

theorem witness_buggy_leaks :
    buggyZipfileInflateLen witnessDeclaredOut witnessActualOut true = some witnessDeclaredOut := rfl

theorem witness_diverges :
    zipfileInflateLen witnessDeclaredOut witnessActualOut true ≠
    buggyZipfileInflateLen witnessDeclaredOut witnessActualOut true := by decide

end SQLiteCodeCert.BugInjection.Historical.H12
