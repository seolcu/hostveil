package docs

import (
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

// Matched on the finding-ID prefix, because a domain's name is prose an author
// may reword.
func TestReadmeDocumentsEveryDomain(t *testing.T) {
	for _, tc := range []struct{ path, heading string }{
		{"README.md", "## What it checks"},
		{"README.ko.md", "## 점검 범위"},
	} {
		body := readRepoFile(t, tc.path)
		table := section(t, body, tc.heading, "## ")
		found := 0
		for _, src := range model.AllSources() {
			want := "`" + src.String() + ".*`"
			if !strings.Contains(table, want) {
				t.Errorf("%s's domain table has no row for %s", tc.path, want)
				continue
			}
			found++
		}
		if found < len(model.AllSources()) {
			continue // the errors above already say which
		}
		// A section that swallowed the whole file would make every Contains above
		// pass.
		if len(table) > len(body)/2 {
			t.Fatalf("the extracted table is %d bytes of a %d-byte %s: the section bounds are wrong",
				len(table), len(body), tc.path)
		}
	}
}

// langDir maps a content language to its path in the generated site.
func langDir(lang string) string {
	if lang == "en" {
		return "."
	}
	return lang
}

// section returns the text between a heading and the next one at the same level.
func section(t *testing.T, doc, heading, nextPrefix string) string {
	t.Helper()
	i := strings.Index(doc, heading)
	if i < 0 {
		t.Fatalf("the document has no %q heading; it was renamed, and this test needs to know", heading)
	}
	rest := doc[i+len(heading):]
	if j := strings.Index(rest, "\n"+nextPrefix); j >= 0 {
		return rest[:j]
	}
	return rest
}
