/-
  SQLiteCodeCert.BugInjection.Historical.H03.Witness — Unpatched Pre-Fix Model (CVE-2025-6965)
-/
namespace SQLiteCodeCert.BugInjection.Historical.H03

/-- Unpatched `analyzeAggregate` (`src/expr.c` prior to `c52e9d97`): lacks `i > mxTerm`
    rejection, allowing arbitrary aggregate term counts past `SQLITE_LIMIT_COLUMN`. -/
def buggyAggTermLimitCheck (_nAggTerms _maxColLimit : Nat) : Bool := true

def witnessNAggTerms : Nat := 10
def witnessMaxColLimit : Nat := 8

end SQLiteCodeCert.BugInjection.Historical.H03
