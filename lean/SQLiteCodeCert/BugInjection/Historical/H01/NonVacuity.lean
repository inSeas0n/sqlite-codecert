/-
  SQLiteCodeCert.BugInjection.Historical.H01.NonVacuity — Witness Divergence Proof (CVE-2025-29088)
-/
import SQLiteCodeCert.Spec.Slot1Core
import SQLiteCodeCert.BugInjection.Historical.H01.Witness

namespace SQLiteCodeCert.BugInjection.Historical.H01

open SQLiteCodeCert.Spec.Slot1Core

theorem witness_patched_true :
    lookasideConfigCheck witnessSz witnessCnt false false = true := rfl

theorem witness_buggy_false :
    buggyLookasideConfigCheck witnessSz witnessCnt false false = false := rfl

theorem witness_diverges :
    lookasideConfigCheck witnessSz witnessCnt false false ≠
    buggyLookasideConfigCheck witnessSz witnessCnt false false := by decide

end SQLiteCodeCert.BugInjection.Historical.H01
