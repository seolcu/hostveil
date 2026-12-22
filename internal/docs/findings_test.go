package docs

import (
	"go/ast"
	"go/token"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

// cmd/sitegen holds each documented finding to the fix registry, but it reads
// only the rows the checks table has. These tests harvest the IDs the checkers
// construct and require the two sets to be equal.

// findingID matches a string that is a namespaced finding ID. The namespace has
// to be a real source, so config names like net.bindIp do not match.
var findingID = regexp.MustCompile(`^(` + sourceAlternation() + `)\.[a-z0-9][a-z0-9.\-]*$`)

// sourceAlternation is every domain's prefix, for use inside a pattern.
func sourceAlternation() string {
	var names []string
	for _, s := range model.AllSources() {
		names = append(names, regexp.QuoteMeta(s.String()))
	}
	return strings.Join(names, "|")
}

// composeRuleID matches compose's bare rule IDs, which reach NewFinding
// through a helper that prefixes them: f("ds016", …) → "compose.ds016".
var composeRuleID = regexp.MustCompile(`^(ds|dr)\d+$`)

// emittedFindingIDs collects every finding ID the checkers can construct from a
// string literal. Any namespaced literal counts wherever it sits, because IDs
// reach the constructor as different arguments, through locals and through table
// fields.
func emittedFindingIDs(t *testing.T) []string {
	t.Helper()
	seen := map[string]bool{}
	walkGoFiles(t, filepath.Join(repoRoot(t), "internal", "check"), func(_ string, _ *token.FileSet, file *ast.File) {
		isCompose := file.Name.Name == "compose"
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := stringLit(n)
			if !ok {
				return true
			}
			switch {
			case findingID.MatchString(lit):
				seen[lit] = true
			case isCompose && composeRuleID.MatchString(lit):
				seen["compose."+lit] = true
			}
			return true
		})
	})
	return slices.Sorted(maps.Keys(seen))
}

// documentedFindingIDs reads the IDs in the English checks page.
// TestBothLanguagesDocumentTheSameFindings holds the Korean one to it.
func documentedFindingIDs(t *testing.T) []string {
	t.Helper()
	page := readRepoFile(t, filepath.Join("cmd", "sitegen", "content", "en", "docs", "checks.html"))
	rows := regexp.MustCompile(`<tr><td><code>([a-z0-9.\-]+)</code></td>`).FindAllStringSubmatch(page, -1)
	if len(rows) == 0 {
		t.Fatal("no finding rows parsed from the checks page; the table markup changed")
	}
	var ids []string
	for _, r := range rows {
		ids = append(ids, r[1])
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

func TestEveryEmittedFindingIsDocumented(t *testing.T) {
	documented := documentedFindingIDs(t)
	for _, id := range emittedFindingIDs(t) {
		if !slices.Contains(documented, id) {
			t.Errorf("checkers can emit %s but cmd/sitegen/content/{en,ko}/docs/checks.html does not "+
				"list it; an undocumented finding also escapes the docs-vs-fix-registry check", id)
		}
	}
}

func TestDocumentedFindingsAreStillEmitted(t *testing.T) {
	emitted := emittedFindingIDs(t)
	for _, id := range documentedFindingIDs(t) {
		if !slices.Contains(emitted, id) {
			t.Errorf("the checks table documents %s but no checker constructs it; "+
				"either the row is stale or the ID was renamed", id)
		}
	}
}

// A checker that builds its IDs in a shape the harvest cannot see would be missing
// from both sets above, and they would agree.
func TestEveryDomainContributesAHarvestedID(t *testing.T) {
	byDomain := map[string]int{}
	for _, id := range emittedFindingIDs(t) {
		byDomain[strings.SplitN(id, ".", 2)[0]]++
	}
	for _, src := range model.AllSources() {
		if byDomain[src.String()] == 0 {
			t.Errorf("no finding ID was harvested for the %s domain; its checker builds IDs in a "+
				"shape emittedFindingIDs cannot see, so nothing requires them to be documented "+
				"(compose needed composeRuleID for exactly this)", src)
		}
	}
}
