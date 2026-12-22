package docs

import (
	"go/ast"
	"go/token"
	"path/filepath"
	"regexp"
	"testing"
)

// evidenceRead matches a fix reading a key off a finding: f.Evidence["port"].
var evidenceRead = regexp.MustCompile(`Evidence\["([a-zA-Z0-9_-]+)"\]`)

// A checker writes evidence keys and a fix reads them to build its actions. When
// a fix reads a key nobody writes, its builder errors, Engine.classify demotes
// the finding to Manual, and the fix button disappears with no explanation.
func TestEveryEvidenceKeyAFixReadsIsWrittenByAChecker(t *testing.T) {
	root := repoRoot(t)
	written := evidenceKeysWritten(t, filepath.Join(root, "internal", "check"))
	read := evidenceKeysRead(t, filepath.Join(root, "internal", "fix"))

	if len(read) == 0 || len(written) == 0 {
		t.Fatalf("harvested %d read and %d written keys; the patterns have stopped matching",
			len(read), len(written))
	}

	for key := range read {
		if !written[key] {
			t.Errorf("internal/fix reads Evidence[%q] and no checker writes it; "+
				"the builder errors, classify demotes the finding to Manual, and the "+
				"user sees a fix button disappear with nothing to say why", key)
		}
	}
}

func evidenceKeysRead(t *testing.T, dir string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	walkGo(t, dir, func(_, src string) {
		for _, m := range evidenceRead.FindAllStringSubmatch(src, -1) {
			out[m[1]] = true
		}
	})
	return out
}

// evidenceKeysWritten collects the first argument of every WithEvidence call
// under the checkers.
func evidenceKeysWritten(t *testing.T, dir string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	walkGoFiles(t, dir, func(_ string, _ *token.FileSet, file *ast.File) {
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "WithEvidence" {
				return true
			}
			if s, ok := stringLit(call.Args[0]); ok {
				out[s] = true
			}
			return true
		})
	})
	// A checker may also assign into the map directly (`f.Evidence["installed"] =
	// "true"`). The pattern cannot tell a write from a read, but checkers do not
	// read evidence.
	walkGo(t, dir, func(_, src string) {
		for _, m := range evidenceRead.FindAllStringSubmatch(src, -1) {
			out[m[1]] = true
		}
	})
	return out
}
