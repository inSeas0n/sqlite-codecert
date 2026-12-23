/-
  SQLiteCodeCert.BugInjection.Historical.H02.Witness — Unpatched Pre-Fix Model (CVE-2025-3277)
-/
namespace SQLiteCodeCert.BugInjection.Historical.H02

/-- Unpatched `concatFuncCore` (`src/func.c` prior to `f4fc2ee2`): 32-bit multiplication
    `(nNotNull - 1) * nSep` wraps signed `int32` past `2147483647` to negative. -/
def buggyConcatWsLenCheck (nNotNull nSep argLen maxLen : Nat) : Bool :=
  if decide (1 < nNotNull) then
    let prod32 := ((nNotNull - 1) * nSep) % 4294967296
    if decide (2147483648 ≤ prod32) then true
    else decide (nNotNull * argLen + prod32 ≤ maxLen)
  else
    decide (nNotNull * argLen ≤ maxLen)

def witnessNNotNull : Nat := 23
def witnessNSep : Nat := 100000000
def witnessArgLen : Nat := 1
def witnessMaxLen : Nat := 1000000000

end SQLiteCodeCert.BugInjection.Historical.H02
