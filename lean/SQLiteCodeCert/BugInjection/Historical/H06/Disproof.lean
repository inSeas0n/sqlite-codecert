/-
  SQLiteCodeCert.BugInjection.Historical.H06.Disproof — Machine-Checked Disproof (CVE-2026-154739)
-/
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.BugInjection.Historical.H06.Witness
import SQLiteCodeCert.BugInjection.Historical.H06.NonVacuity

namespace SQLiteCodeCert.BugInjection.Historical.H06

open SQLiteCodeCert.Spec

theorem buggy_not_safe : ¬ Fts5LeafPgszPadSafe buggyFts5LeafPgszPadCheck := by
  intro hsafe
  have h := (hsafe witnessReqPgsz witnessLeafExtra).2 (by decide) (by decide) (by decide)
  exact Bool.noConfusion (h.symm.trans witness_buggy_false)

end SQLiteCodeCert.BugInjection.Historical.H06
