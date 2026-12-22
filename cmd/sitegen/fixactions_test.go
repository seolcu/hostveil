package main

import (
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/fix"
)

func TestFixActionsCoversEveryRegisteredID(t *testing.T) {
	for _, lang := range docLangs {
		out, err := renderFixActions(lang)
		if err != nil {
			t.Fatalf("%s: renderFixActions: %v", lang, err)
		}
		if out == "" {
			t.Fatalf("%s: renderFixActions returned nothing", lang)
		}
		for _, id := range fix.Default().Patterns() {
			if !strings.Contains(out, "<code>"+id+"</code>") {
				t.Errorf("%s: %s is registered but the fix-actions section does not mention it", lang, id)
			}
		}
	}
}

// fixtest builds these fixes against placeholder paths, and one under /tmp would
// look broken on a docs page.
func TestFixActionsNeverPublishesTestScaffolding(t *testing.T) {
	out, err := renderFixActions("en")
	if err != nil {
		t.Fatalf("renderFixActions: %v", err)
	}
	if strings.Contains(out, "/tmp/") {
		t.Error("the generated fix-actions section contains a /tmp/ path; " +
			"fixtest.Finding is supplying an evidence value that reads as test scaffolding; " +
			"see the doc comment on fixtest.Finding")
	}
}

func TestFixActionsRendersNoLiteralBackticks(t *testing.T) {
	out, err := renderFixActions("en")
	if err != nil {
		t.Fatalf("renderFixActions: %v", err)
	}
	if strings.Contains(out, "`") {
		t.Error("the generated fix-actions section contains a literal backtick; it should have gone through inline()")
	}
}

// Every fixable row links to its entry, and every link has an entry to land on.
func TestFixColumnLinksResolveAndCoverEveryFixableRow(t *testing.T) {
	registry := fix.Default()
	for _, lang := range docLangs {
		src, err := assets.ReadFile("content/" + lang + "/docs/checks.html")
		if err != nil {
			t.Fatalf("%s: reading checks.html: %v", lang, err)
		}
		linked := linkFixColumnRows(string(src), registry)

		actions, err := renderFixActions(lang)
		if err != nil {
			t.Fatalf("%s: renderFixActions: %v", lang, err)
		}

		for _, id := range registry.Patterns() {
			want := `href="#fix-` + id + `"`
			if !strings.Contains(linked, want) {
				t.Errorf("%s: %s is registered but its Fix-column cell was not linked (%s)", lang, id, want)
			}
			anchor := `id="fix-` + id + `"`
			if !strings.Contains(actions, anchor) {
				t.Errorf("%s: %s has a Fix-column link but renderFixActions emits no %s to land on", lang, id, anchor)
			}
		}
	}
}
