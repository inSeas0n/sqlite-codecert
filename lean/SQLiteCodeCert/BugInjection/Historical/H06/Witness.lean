/-
  SQLiteCodeCert.BugInjection.Historical.H06.Witness — Unpatched Pre-Fix Model (CVE-2026-154739)
-/
namespace SQLiteCodeCert.BugInjection.Historical.H06

/-- Unpatched `sqlite3Fts5ConfigSetValue` (`ext/fts5/fts5_config.c` prior to `2f98790d`):
    stores `pgsz = 65536` unclamped, causing `pgsz + leafExtra` to overflow the 16-bit `szLeaf`. -/
def buggyFts5LeafPgszPadCheck (reqPgsz leafExtra : Nat) : Bool :=
  decide (32 ≤ reqPgsz) && decide (reqPgsz ≤ 65536) && decide (reqPgsz + leafExtra ≤ 65535)

def witnessReqPgsz : Nat := 65536
def witnessLeafExtra : Nat := 14

end SQLiteCodeCert.BugInjection.Historical.H06
