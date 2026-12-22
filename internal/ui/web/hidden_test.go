package web

import (
	"regexp"
	"strings"
	"testing"
)

// app.js hides a band with el.hidden = true. A class rule such as
// `.delta { display: flex }` has the same specificity as the browser's [hidden]
// rule and wins, so each band needs a [hidden] rule of its own or it shows as an
// empty bordered strip.
//
// A blanket `[hidden] { display: none !important }` would not do: the layout
// rules show .verdict and .rail while they carry the attribute.
func TestEveryBandThatStartsHiddenStaysHidden(t *testing.T) {
	html := readAsset(t, "index.html")
	sheet := readAsset(t, "app.css")

	tag := regexp.MustCompile(`<[a-z]+ class="([a-z0-9 -]+)"[^>]*\shidden\s*>`)
	found := tag.FindAllStringSubmatch(html, -1)
	if len(found) == 0 {
		t.Fatal("no elements with a hidden attribute in index.html; has the markup moved?")
	}

	for _, m := range found {
		for _, class := range strings.Fields(m[1]) {
			hiddenRule := regexp.MustCompile(`\.` + regexp.QuoteMeta(class) + `\[hidden\]\s*{[^}]*display:\s*none`)
			baseNone := regexp.MustCompile(`\.` + regexp.QuoteMeta(class) + `\s*{[^}]*display:\s*none`)
			if hiddenRule.MatchString(sheet) || baseNone.MatchString(sheet) {
				continue
			}
			t.Errorf(".%s starts hidden in index.html but app.css has no rule that keeps it hidden: "+
				"add `.%s[hidden] { display: none; }` beside its other rules", class, class)
		}
	}
}
