/-
  SQLiteCodeCert.BugInjection.Historical.H11.Witness — Unpatched Pre-Fix Model (CVE-2026-119379)
-/
namespace SQLiteCodeCert.BugInjection.Historical.H11

/-- Unpatched `sessionChangesetApply` (`ext/session/sqlite3session.c` prior to `64459c87`):
    skips table re-initialization when a repeated header shares the same table name, leaving
    the stale `aUpdateMask` size unchecked against `hdr2Cols`. -/
def buggySessionTableHeaderMaskCheck (tableNCols hdr2Cols : Nat) (repeatedSameName : Bool) : Bool :=
  if repeatedSameName then decide (0 < tableNCols)
  else decide (0 < tableNCols) && decide (hdr2Cols = tableNCols)

def witnessTableNCols : Nat := 2
def witnessHdr2Cols : Nat := 64

end SQLiteCodeCert.BugInjection.Historical.H11
