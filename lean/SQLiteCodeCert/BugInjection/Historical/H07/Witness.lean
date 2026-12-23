/-
  SQLiteCodeCert.BugInjection.Historical.H07.Witness — Unpatched Pre-Fix Model (CVE-2026-154740)
-/
namespace SQLiteCodeCert.BugInjection.Historical.H07

/-- Unpatched `sqlite3Fts5PoslistNext64` (`ext/fts5/fts5_buffer.c` prior to `2e21a28e`):
    checks only `iVal < 2` and omits `i > n`, over-reading past a trailing bare column marker. -/
def buggyFts5PoslistNextCheck (_poslistLen _cursorAfterCol posVal : Nat) : Bool :=
  decide (2 ≤ posVal)

def witnessPoslistLen : Nat := 1
def witnessCursorAfterCol : Nat := 3
def witnessPosVal : Nat := 89

end SQLiteCodeCert.BugInjection.Historical.H07
