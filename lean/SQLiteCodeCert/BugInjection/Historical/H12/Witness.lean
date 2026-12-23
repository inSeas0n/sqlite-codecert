/-
  SQLiteCodeCert.BugInjection.Historical.H12.Witness — Unpatched Pre-Fix Model (CVE-2025-70873)
-/
namespace SQLiteCodeCert.BugInjection.Historical.H12

/-- Unpatched `zipfileInflate` (`ext/misc/zipfile.c` prior to `5a05c59d`): returns `nOut`
    (`declaredOut`) instead of `str.total_out` (`actualOut`), leaking uninitialized heap bytes. -/
def buggyZipfileInflateLen (declaredOut actualOut : Nat) (validDeflate : Bool) : Option Nat :=
  if validDeflate && decide (actualOut ≤ declaredOut) then some declaredOut
  else none

def witnessDeclaredOut : Nat := 64
def witnessActualOut : Nat := 5

end SQLiteCodeCert.BugInjection.Historical.H12
