/-
  SQLiteCodeCert.BugInjection.Historical.H05.NonVacuity — Witness Divergence Proof (CVE-2026-152923)
-/
import SQLiteCodeCert.Spec.Slot2Fts5
import SQLiteCodeCert.BugInjection.Historical.H05.Witness

namespace SQLiteCodeCert.BugInjection.Historical.H05

open SQLiteCodeCert.Spec.Slot2Fts5

theorem witness_patched_false :
    fts5AuxCursorCheck true witnessPlanKind true = false := rfl

theorem witness_buggy_true :
    buggyFts5AuxCursorCheck true witnessPlanKind true = true := rfl

theorem witness_diverges :
    fts5AuxCursorCheck true witnessPlanKind true ≠
    buggyFts5AuxCursorCheck true witnessPlanKind true := by decide

end SQLiteCodeCert.BugInjection.Historical.H05
