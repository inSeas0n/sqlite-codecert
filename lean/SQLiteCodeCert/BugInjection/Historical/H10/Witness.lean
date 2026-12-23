/-
  SQLiteCodeCert.BugInjection.Historical.H10.Witness — Unpatched Pre-Fix Model (CVE-2026-156328)
-/
namespace SQLiteCodeCert.BugInjection.Historical.H10

/-- Unpatched `fixLeafParent` (`ext/rtree/rtree.c` prior to `7bc8f5b4`): checks only for
    direct node-id loops (`pTest == 0`) without bounding chain length `n <= pRtree->iDepth`. -/
def buggyRtreeParentDepthCheck (_treeDepth _chainLen : Nat) (hasLoop : Bool) : Bool :=
  !hasLoop

def witnessTreeDepth : Nat := 0
def witnessChainLen : Nat := 100

end SQLiteCodeCert.BugInjection.Historical.H10
