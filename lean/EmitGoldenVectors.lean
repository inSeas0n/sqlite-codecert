/-
  EmitGoldenVectors — Concatenates Golden Vectors from all 3 Disjoint SMAT Slots
  Honors `--stdout` (for CI diff checks) and `--out <path>` (default `../artifacts/golden_vectors.json`).
-/
import SQLiteCodeCert

open SQLiteCodeCert.Spec.VectorSchema

namespace EmitGoldenVectors

def allRows : List GoldenVector :=
  SQLiteCodeCert.Spec.Slot1Core.goldenVectors ++
  SQLiteCodeCert.Spec.Slot2Fts5.goldenVectors ++
  SQLiteCodeCert.Spec.Slot3ExtLayout.goldenVectors

def renderJson : String :=
  renderGoldenVectorsJson allRows

end EmitGoldenVectors

def main (args : List String) : IO Unit := do
  let json := EmitGoldenVectors.renderJson
  match args with
  | ["--stdout"] =>
      IO.print json
  | ["--out", p] =>
      let outPath := System.FilePath.mk p
      IO.FS.writeFile outPath json
      IO.println s!"Wrote {outPath} ({json.utf8ByteSize} bytes, {EmitGoldenVectors.allRows.length} vectors)"
  | [p] =>
      let outPath := System.FilePath.mk p
      IO.FS.writeFile outPath json
      IO.println s!"Wrote {outPath} ({json.utf8ByteSize} bytes, {EmitGoldenVectors.allRows.length} vectors)"
  | _ =>
      let outPath := System.FilePath.mk "../artifacts/golden_vectors.json"
      IO.FS.writeFile outPath json
      IO.println s!"Wrote {outPath} ({json.utf8ByteSize} bytes, {EmitGoldenVectors.allRows.length} vectors)"
