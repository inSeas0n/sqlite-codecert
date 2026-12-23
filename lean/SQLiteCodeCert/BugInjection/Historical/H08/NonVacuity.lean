/-
  SQLiteCodeCert.BugInjection.Historical.H08.NonVacuity — Witness Divergence Proof (CVE-2026-119374)
-/
import SQLiteCodeCert.Spec.Slot2Fts5
import SQLiteCodeCert.BugInjection.Historical.H08.Witness

namespace SQLiteCodeCert.BugInjection.Historical.H08

open SQLiteCodeCert.Spec.Slot2Fts5

theorem witness_patched_false :
    fts5SecureDeleteFooterCheck witnessNPg witnessDeltas = false := rfl

theorem witness_buggy_true :
    buggyFts5SecureDeleteFooterCheck witnessNPg witnessDeltas = true := rfl

theorem witness_diverges :
    fts5SecureDeleteFooterCheck witnessNPg witnessDeltas ≠
    buggyFts5SecureDeleteFooterCheck witnessNPg witnessDeltas := by decide

end SQLiteCodeCert.BugInjection.Historical.H08
