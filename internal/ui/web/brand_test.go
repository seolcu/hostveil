package web

import (
	"net/http"
	"strings"
	"testing"
)

// favicon.svg has an opaque tile because a tab's background is unknown;
// mark.svg has none. A missing file leaves a broken icon or an empty gap.
func TestBrandAssetsAreServed(t *testing.T) {
	s, _ := testServer(t)
	for _, path := range []string{"/favicon.svg", "/mark.svg"} {
		rec := serve(s, authed(s, localRequest(http.MethodGet, path, nil)))
		if rec.Code != http.StatusOK {
			t.Errorf("%s returned %d", path, rec.Code)
		}
		// The browser refuses an SVG served under another type.
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "image/svg+xml") {
			t.Errorf("%s Content-Type = %q, want image/svg+xml", path, ct)
		}
		if !strings.Contains(rec.Body.String(), "<svg") {
			t.Errorf("%s does not look like an SVG:\n%s", path, rec.Body)
		}
	}
}

// Renaming an asset without its reference loses the mark with no error.
func TestBrandAssetsAreReferenced(t *testing.T) {
	index := readAsset(t, "index.html")
	if !strings.Contains(index, `rel="icon"`) || !strings.Contains(index, `href="/favicon.svg"`) {
		t.Error(`index.html does not link the favicon (rel="icon" href="/favicon.svg")`)
	}

	css := readAsset(t, "app.css")
	if !strings.Contains(css, "url(/mark.svg)") {
		t.Error("app.css no longer paints the brand from /mark.svg")
	}
}
