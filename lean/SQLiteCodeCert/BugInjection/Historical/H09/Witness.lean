/-
  SQLiteCodeCert.BugInjection.Historical.H09.Witness — Unpatched Pre-Fix Model (CVE-2026-119378)
-/
namespace SQLiteCodeCert.BugInjection.Historical.H09

/-- Unpatched `nodeWrite` (`ext/rtree/rtree.c` prior to `d21bd37c`): inserts `pNode` into the
    node hash table unconditionally even when `sqlite3_last_insert_rowid()` returns `0`. -/
def buggyRtreeNodeWriteCheck (_priorNodeId _lastInsertRowid : Nat) : Bool := true

def witnessPriorNodeId : Nat := 0
def witnessLastInsertRowid : Nat := 0

end SQLiteCodeCert.BugInjection.Historical.H09
