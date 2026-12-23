/-
  SQLiteCodeCert.BugInjection.Historical.H05.Witness — Unpatched Pre-Fix Model (CVE-2026-152923)
-/
namespace SQLiteCodeCert.BugInjection.Historical.H05

/-- Unpatched `fts5ApiCallback` (`ext/fts5/fts5_main.c` prior to `3504ed01`): omits
    `CsrFlagTest(pCsr, FTS5CSR_EOF)`, passing an exhausted cursor to auxiliary functions. -/
def buggyFts5AuxCursorCheck (hasCursor : Bool) (planKind : Nat) (_isEof : Bool) : Bool :=
  if hasCursor then
    if decide (planKind = 0) then false
    else if decide (planKind = 2) then false
    else true
  else
    false

def witnessPlanKind : Nat := 1

end SQLiteCodeCert.BugInjection.Historical.H05
