package history

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Checkpoints are the only copy of what a fix overwrote, and os.WriteFile
// truncates its target before writing, so a crash can leave a prefix of the
// file. A unit test cannot provoke that reliably, so this one reads the source
// and fails on any call that is not atomic.
func TestNoProductionWriteBypassesAtomicWrite(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}

	checked := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		checked++
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || pkg.Name != "os" {
				return true
			}
			// Only creating or replacing contents can leave a truncated file.
			if sel.Sel.Name == "WriteFile" || sel.Sel.Name == "Create" {
				t.Errorf("%s calls os.%s; every write in this package must go through platform.WriteFileAtomic",
					name, sel.Sel.Name)
			}
			return true
		})
	}
	// A glob that matched no production file would check nothing.
	if checked < 2 {
		t.Fatalf("only %d production files scanned; the package layout moved and this test did not", checked)
	}
}

// The delta is computed from the snapshot, so its bytes must not change.
func TestSaveReportRoundTrips(t *testing.T) {
	s := NewStore(t.TempDir())
	want := []byte(`{"findings":[],"score":{"overall":42}}`)
	if err := s.SaveReport(NewScanID(), want); err != nil {
		t.Fatal(err)
	}

	got, ok, err := s.LastReport()
	if err != nil || !ok {
		t.Fatalf("LastReport() = ok %v, err %v", ok, err)
	}
	if string(got) != string(want) {
		t.Errorf("round-tripped %q, want %q", got, want)
	}

	// A temp file left beside the target would sort in as a snapshot, and
	// LastReport could return it.
	entries, err := os.ReadDir(filepath.Join(s.dir, "scans"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Errorf("scans dir holds %v, want exactly one snapshot", names)
	}
}
