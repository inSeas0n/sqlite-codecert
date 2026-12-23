/-
  SQLiteCodeCert.BugInjection.Historical.H08.Witness — Unpatched Pre-Fix Model (CVE-2026-119374)
-/
namespace SQLiteCodeCert.BugInjection.Historical.H08

/-- Unpatched `fts5DoSecureDelete` (`ext/fts5/fts5_index.c` prior to `d9de6eed`): accumulates
    `int iKeyIn` with no `iKeyIn > nPg` bounds guard, allowing footer corruption overruns. -/
def buggyFts5SecureDeleteFooterCheck (_nPg : Nat) (_deltas : List Nat) : Bool := true

def witnessNPg : Nat := 300
def witnessDeltas : List Nat := [4, 10, 4294967295]

end SQLiteCodeCert.BugInjection.Historical.H08
