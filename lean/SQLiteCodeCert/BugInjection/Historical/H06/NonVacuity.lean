/-
  SQLiteCodeCert.BugInjection.Historical.H06.NonVacuity — Witness Divergence Proof (CVE-2026-154739)
-/
import SQLiteCodeCert.Spec.Slot2Fts5
import SQLiteCodeCert.BugInjection.Historical.H06.Witness

namespace SQLiteCodeCert.BugInjection.Historical.H06

open SQLiteCodeCert.Spec.Slot2Fts5

theorem witness_patched_true :
    fts5LeafPgszPadCheck witnessReqPgsz witnessLeafExtra = true := rfl

theorem witness_buggy_false :
    buggyFts5LeafPgszPadCheck witnessReqPgsz witnessLeafExtra = false := rfl

theorem witness_diverges :
    fts5LeafPgszPadCheck witnessReqPgsz witnessLeafExtra ≠
    buggyFts5LeafPgszPadCheck witnessReqPgsz witnessLeafExtra := by decide

end SQLiteCodeCert.BugInjection.Historical.H06
