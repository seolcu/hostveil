package docs

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/fix"
)

// Every finding a checker can emit has a fix or is named, with a reason, in the
// doc comment on fix.Default(). TestKnownUnregisteredFindings checks the other
// side: nothing named there has acquired a fix.
func TestEveryFindingIsEitherFixableOrDeclinedOnPurpose(t *testing.T) {
	registry := fix.Default()
	declined := declinedInRegister(t)

	for _, id := range emittedFindingIDs(t) {
		if registry.Has(id) {
			continue
		}
		if declined[id] {
			continue
		}
		// A source-wide entry (sysctl.*) covers its whole domain.
		if src, _, ok := strings.Cut(id, "."); ok && declined[src+".*"] {
			continue
		}
		t.Errorf("%s has no registered fix and no entry in fix.Default()'s register of "+
			"intentionally unfixed findings; it is Manual by omission, which a user cannot "+
			"tell from Manual by decision", id)
	}
}

// registerID matches an ID as the register writes it, including the source-wide
// glob form.
var registerID = regexp.MustCompile(`\b(` + sourceAlternation() + `)\.(\*|[a-z0-9][a-z0-9.\-]*)`)

// declinedInRegister returns every finding ID named in the doc comment on
// fix.Default. The comment is read directly because it is what a maintainer
// edits.
func declinedInRegister(t *testing.T) map[string]bool {
	t.Helper()
	path := filepath.Join(repoRoot(t), "internal", "fix", "register.go")
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	var doc string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && fn.Name.Name == "Default" && fn.Doc != nil {
			doc = fn.Doc.Text()
		}
	}
	if doc == "" {
		t.Fatal("fix.Default has no doc comment; the register of-unfixed findings is gone")
	}

	out := map[string]bool{}
	for _, m := range registerID.FindAllString(doc, -1) {
		out[m] = true
	}
	if len(out) < 10 {
		t.Fatalf("only %d finding IDs extracted from the register (%v): extraction is broken",
			len(out), out)
	}
	return out
}

// unfixableInDocs returns every finding the checks table shows with no fix. The
// register cannot be used for this, because it also names fixable findings as
// counter-examples. cmd/sitegen's TestDocumentedFixKindsMatchTheRegistry holds
// the table's Fix column to the registry.
func unfixableInDocs(t *testing.T) map[string]bool {
	t.Helper()
	page := readRepoFile(t, filepath.Join("cmd", "sitegen", "content", "en", "docs", "checks.html"))
	rows := regexp.MustCompile(`<tr><td><code>([a-z0-9.\-]+)</code></td>.*?<td>([^<]*)</td></tr>`).
		FindAllStringSubmatch(page, -1)
	if len(rows) == 0 {
		t.Fatal("no finding rows parsed from the checks page; the table markup changed")
	}
	out := map[string]bool{}
	for _, r := range rows {
		if r[2] == "Manual" || r[2] == "Unavailable" {
			out[r[1]] = true
		}
	}
	if len(out) < 8 {
		t.Fatalf("only %d unfixable findings parsed from the checks table: extraction is broken, "+
			"not the table", len(out))
	}
	return out
}

// fix.WhyNoFix is what a user reads on a finding with no fix.
func TestEveryDeclinedFindingSaysWhy(t *testing.T) {
	unfixable := unfixableInDocs(t)

	for id := range unfixable {
		if fix.WhyNoFix(id) == "" {
			t.Errorf("%s reaches a user with no fix and fix.WhyNoFix has nothing to say about it; "+
				"they see a finding with no button and no reason", id)
		}
	}

	// A reason for a finding that has a fix would never be shown.
	declined := declinedInRegister(t)
	for _, id := range fix.DeclinedIDs() {
		if strings.HasSuffix(id, ".*") {
			if !declined[id] {
				t.Errorf("fix.WhyNoFix has a domain-wide entry %s that the register does not "+
					"argue for as a domain", id)
			}
			continue
		}
		if !unfixable[id] {
			t.Errorf("fix.WhyNoFix explains %s, which the checks table says a user can fix; "+
				"the reason would never be shown", id)
		}
	}
}
