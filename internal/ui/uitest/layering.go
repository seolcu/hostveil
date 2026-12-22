package uitest

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Forbidden are the packages a UI may not import. Everything in them is
// reachable only through the engine.
var Forbidden = []string{
	"internal/fix",
	"internal/history",
	"internal/check",
	"internal/compose",
	// Both UIs export through Engine.Export and Engine.ExportFormats.
	"internal/report",
}

// AssertThinUI fails if any production file in the calling package's directory
// imports something a UI may not. It reads ".", so each UI package has to call
// it from its own test.
func AssertThinUI(t *testing.T) {
	t.Helper()

	for _, path := range productionGoFiles(t) {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range file.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			for _, bad := range Forbidden {
				if strings.Contains(p, bad) {
					t.Errorf("%s imports forbidden package %q; a UI must go through core", path, p)
				}
			}
		}
	}
}

// productionGoFiles lists the non-test .go files in the working directory.
func productionGoFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		out = append(out, filepath.Join(".", name))
	}
	if len(out) == 0 {
		t.Fatal("no production Go files found; the layering check would pass vacuously")
	}
	return out
}
