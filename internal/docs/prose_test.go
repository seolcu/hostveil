package docs

import (
	"go/ast"
	"go/token"
	"path/filepath"
	"regexp"
	"testing"
)

// leakedSelector matches a Go selector expression sitting in prose, such as
// t.image. Requiring three characters after the dot keeps "e.g." out, and dotted
// names such as docker.sock have no word boundary before a lone letter.
var leakedSelector = regexp.MustCompile(`\b[a-z]\.[a-z][A-Za-z0-9_]{2,}\b`)

// proseRoots are the packages whose string literals are read by a person.
var proseRoots = []string{
	filepath.Join("internal", "check"),
	filepath.Join("internal", "fix"),
	filepath.Join("internal", "model"),
}

// The leak it looks for is a rename that also rewrote the text of a finding.
func TestNoFindingProseCarriesAGoIdentifier(t *testing.T) {
	if !leakedSelector.MatchString("The t.image nginx:1.21 ships 12 vulnerabilities") {
		t.Fatal("the pattern does not match a leaked identifier")
	}
	root := repoRoot(t)
	checked := 0
	for _, rel := range proseRoots {
		walkGoFiles(t, filepath.Join(root, rel), func(path string, fset *token.FileSet, file *ast.File) {
			ast.Inspect(file, func(n ast.Node) bool {
				text, ok := stringLit(n)
				if !ok {
					return true
				}
				checked++
				for _, m := range leakedSelector.FindAllString(text, -1) {
					relPath, _ := filepath.Rel(root, path)
					t.Errorf("%s:%d has %q inside a string; a Go identifier reached prose a user reads:\n  %s",
						relPath, fset.Position(n.Pos()).Line, m, text)
				}
				return true
			})
		})
	}
	if checked == 0 {
		t.Fatal("no string literals were examined; this check would pass vacuously")
	}
}
