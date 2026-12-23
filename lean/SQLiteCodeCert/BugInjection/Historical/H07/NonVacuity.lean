/-
  SQLiteCodeCert.BugInjection.Historical.H07.NonVacuity — Witness Divergence Proof (CVE-2026-154740)
-/
import SQLiteCodeCert.Spec.Slot2Fts5
import SQLiteCodeCert.BugInjection.Historical.H07.Witness

namespace SQLiteCodeCert.BugInjection.Historical.H07

open SQLiteCodeCert.Spec.Slot2Fts5

theorem witness_patched_false :
    fts5PoslistNextCheck witnessPoslistLen witnessCursorAfterCol witnessPosVal = false := rfl

theorem witness_buggy_true :
    buggyFts5PoslistNextCheck witnessPoslistLen witnessCursorAfterCol witnessPosVal = true := rfl

theorem witness_diverges :
    fts5PoslistNextCheck witnessPoslistLen witnessCursorAfterCol witnessPosVal ≠
    buggyFts5PoslistNextCheck witnessPoslistLen witnessCursorAfterCol witnessPosVal := by decide

end SQLiteCodeCert.BugInjection.Historical.H07
