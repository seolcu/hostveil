package docs

import (
	"go/ast"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// Two questions are asked of a finding. "Is this risk still standing" is Active,
// because a fix waiting on a restart has changed nothing an attacker can see.
// "Has Hostveil applied a fix here" is Fixed. Outside internal/model, production
// code calls Active or IsAutoFixable; the files that need the second question are
// listed here.
var fixedIsTheRightQuestion = map[string]string{
	"internal/core/batch.go": "the batch skip asks whether Hostveil has already applied something here, " +
		"and for a pending fix it has; asking Active would re-apply it on every run until the " +
		"operator restarted the service, writing a checkpoint each time over an unchanged file",
	"internal/core/reportstate.go": "markFixed and unmarkFixed are what set and clear the flag, so they " +
		"are the one place that has to name it",
	"cmd/hostveil/fix.go": "fixAll's eligibility loop asks the batch's question, and it covers the " +
		"Review branch as well as the Auto one, so IsAutoFixable is too narrow for it",
}

// This reads the source because the two questions have the same answer until a
// fix is applied, so tests that build their own findings pass either way.
func TestNoRendererDecidesForItselfWhetherAPendingFindingCounts(t *testing.T) {
	root := repoRoot(t)
	for _, dir := range []string{"cmd", "internal"} {
		walkGoFiles(t, filepath.Join(root, dir), func(path string, fset *token.FileSet, file *ast.File) {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				t.Fatal(err)
			}
			rel = filepath.ToSlash(rel)
			// model defines the predicates.
			if _, named := fixedIsTheRightQuestion[rel]; named || strings.HasPrefix(rel, "internal/model/") {
				return
			}
			for _, line := range fixedReads(fset, file) {
				t.Errorf("%s reads .Fixed at line %d.\n"+
					"  Ask model.Finding.Active (is the risk still standing) or IsAutoFixable (would\n"+
					"  the batch apply this) instead. If Fixed is the question here, add the file to\n"+
					"  fixedIsTheRightQuestion with the reason.", rel, line)
			}
		})
	}
}

// fixedReads returns the source lines where a .Fixed selector is read.
// Assignments are how the flag is set and are not reported.
func fixedReads(fset *token.FileSet, file *ast.File) []int {
	assigned := map[ast.Expr]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok {
			for _, lhs := range as.Lhs {
				assigned[lhs] = true
			}
		}
		return true
	})
	var lines []int
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok || sel.Sel == nil || sel.Sel.Name != "Fixed" || assigned[sel] {
			return true
		}
		lines = append(lines, fset.Position(sel.Sel.NamePos).Line)
		return true
	})
	return lines
}

// The dashboard cannot call into Go and keeps its own copy of the predicates.
func TestTheDashboardsCopyOfTheActiveRuleMatches(t *testing.T) {
	js := readRepoFile(t, filepath.Join("internal", "ui", "web", "assets", "app.js"))

	for _, want := range []struct{ rule, why string }{
		{"!x.fixed || x.pending",
			"active() must keep a pending finding on the page; the score is still charging it, " +
				"and a row that vanished while the number stayed put is a number with nothing behind it"},
		{"!f.fixed && !!(REM[f.remediation]",
			"isAuto() must exclude a pending finding, or the operator can mark a row into a batch " +
				"that reports it back as skipped; the word that also means there is no fix for it"},
	} {
		if !strings.Contains(js, want.rule) {
			t.Errorf("app.js no longer contains %q.\n  %s", want.rule, want.why)
		}
	}
}
