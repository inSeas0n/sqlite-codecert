/-
  SQLiteCodeCert.BugInjection.Historical.H04.Witness — Unpatched Pre-Fix Model (CVE-2022-35737)
-/
namespace SQLiteCodeCert.BugInjection.Historical.H04

/-- Unpatched `sqlite3_str_vappendf` (`src/printf.c` prior to `077e17b5`): 32-bit signed
    `int n` overflows past `2147483647` on `> 1 GiB` quote-dense strings and bypasses `n > etBUFSIZE`. -/
def buggyPrintfEscapeLenCheck (strLen nQuotes maxAlloc : Nat) : Bool :=
  let n32 := (strLen + nQuotes + 3) % 4294967296
  if decide (2147483648 ≤ n32) then true
  else decide (n32 ≤ maxAlloc)

def witnessStrLen : Nat := 1074000000
def witnessNQuotes : Nat := 1074000000
def witnessMaxAlloc : Nat := 1000000000

end SQLiteCodeCert.BugInjection.Historical.H04
