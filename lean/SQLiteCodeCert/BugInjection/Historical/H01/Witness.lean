/-
  SQLiteCodeCert.BugInjection.Historical.H01.Witness — Unpatched Pre-Fix Model (CVE-2025-29088)
-/
namespace SQLiteCodeCert.BugInjection.Historical.H01

/-- Unpatched `setupLookaside` (`src/main.c` prior to `56d2fd00`): omits `sz > 65528` clamp,
    truncating `(u16)65536 = 0` and leaving `sz * nBig` in 32-bit `int`. -/
def buggyLookasideConfigCheck (sz cnt : Nat) (szNeg cntNeg : Bool) : Bool :=
  if szNeg || cntNeg || decide (cnt < 1) then false
  else
    let r := (sz / 8) * 8
    if decide (r ≤ 8) then false
    else decide (0 < r % 65536)

def witnessSz : Nat := 65536
def witnessCnt : Nat := 2

end SQLiteCodeCert.BugInjection.Historical.H01
