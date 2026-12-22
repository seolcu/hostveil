package docs

import (
	"go/ast"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// mutatingCalls are the ways a package could change the host.
var mutatingCalls = map[string][]string{
	"os":       {"WriteFile", "Remove", "RemoveAll", "Create", "OpenFile", "Chmod", "Chown", "Mkdir", "MkdirAll", "Rename", "Truncate", "Symlink", "Link"},
	"exec":     {"Command", "CommandContext"},
	"platform": {"WriteFileAtomic", "WriteFileAtomicBeneath", "ChmodNoFollow", "ChmodBeneath", "ChownNoFollow", "ChownNoFollowPath"},
}

// Checkers are read-only. That is what makes a scan safe on a production server,
// and what lets Engine.Scan share one command cache across them.
func TestNoCheckerMutatesTheHost(t *testing.T) {
	root := repoRoot(t)
	checked := 0

	walkGoFiles(t, filepath.Join(root, "internal", "check"), func(path string, _ *token.FileSet, file *ast.File) {
		// checktest builds hosts for tests to scan, and writes fixtures.
		if strings.Contains(path, filepath.Join("check", "checktest")) {
			return
		}
		checked++
		rel, _ := filepath.Rel(root, path)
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
			if !ok {
				return true
			}
			for _, name := range mutatingCalls[pkg.Name] {
				if sel.Sel.Name == name {
					t.Errorf("%s calls %s.%s; checkers are read-only, and everything from the "+
						"shared scan cache to running a scan on somebody's production host rests on it",
						rel, pkg.Name, name)
				}
			}
			return true
		})
	})

	if checked < 12 {
		t.Fatalf("only %d checker files were examined; this check would pass vacuously", checked)
	}
}
