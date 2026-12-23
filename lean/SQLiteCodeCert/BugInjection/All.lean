/-
  SQLiteCodeCert.BugInjection.All — Aggregate 12/12 Historical CVE Disproof Re-Export
-/
import SQLiteCodeCert.Spec.SecuritySpec
import SQLiteCodeCert.BugInjection.Historical.H01.Disproof
import SQLiteCodeCert.BugInjection.Historical.H02.Disproof
import SQLiteCodeCert.BugInjection.Historical.H03.Disproof
import SQLiteCodeCert.BugInjection.Historical.H04.Disproof
import SQLiteCodeCert.BugInjection.Historical.H05.Disproof
import SQLiteCodeCert.BugInjection.Historical.H06.Disproof
import SQLiteCodeCert.BugInjection.Historical.H07.Disproof
import SQLiteCodeCert.BugInjection.Historical.H08.Disproof
import SQLiteCodeCert.BugInjection.Historical.H09.Disproof
import SQLiteCodeCert.BugInjection.Historical.H10.Disproof
import SQLiteCodeCert.BugInjection.Historical.H11.Disproof
import SQLiteCodeCert.BugInjection.Historical.H12.Disproof

namespace SQLiteCodeCert.BugInjection

open SQLiteCodeCert.Spec

/-- All 12 pre-patch historical SQLite CVEs (`H01`–`H12`) are constructively disproved. -/
theorem allTwelveHistoricalBugsDisproved :
    ¬ LookasideConfigSafe Historical.H01.buggyLookasideConfigCheck ∧
    ¬ ConcatWsLenSafe Historical.H02.buggyConcatWsLenCheck ∧
    ¬ AggTermLimitSafe Historical.H03.buggyAggTermLimitCheck ∧
    ¬ PrintfEscapeLenSafe Historical.H04.buggyPrintfEscapeLenCheck ∧
    ¬ Fts5AuxCursorSafe Historical.H05.buggyFts5AuxCursorCheck ∧
    ¬ Fts5LeafPgszPadSafe Historical.H06.buggyFts5LeafPgszPadCheck ∧
    ¬ Fts5PoslistNextSafe Historical.H07.buggyFts5PoslistNextCheck ∧
    ¬ Fts5SecureDeleteFooterSafe Historical.H08.buggyFts5SecureDeleteFooterCheck ∧
    ¬ RtreeNodeWriteSafe Historical.H09.buggyRtreeNodeWriteCheck ∧
    ¬ RtreeParentDepthSafe Historical.H10.buggyRtreeParentDepthCheck ∧
    ¬ SessionTableHeaderMaskSafe Historical.H11.buggySessionTableHeaderMaskCheck ∧
    ¬ ZipfileInflateLenSafe Historical.H12.buggyZipfileInflateLen :=
  ⟨Historical.H01.buggy_not_safe, Historical.H02.buggy_not_safe, Historical.H03.buggy_not_safe, Historical.H04.buggy_not_safe, Historical.H05.buggy_not_safe, Historical.H06.buggy_not_safe, Historical.H07.buggy_not_safe, Historical.H08.buggy_not_safe, Historical.H09.buggy_not_safe, Historical.H10.buggy_not_safe, Historical.H11.buggy_not_safe, Historical.H12.buggy_not_safe⟩

end SQLiteCodeCert.BugInjection
