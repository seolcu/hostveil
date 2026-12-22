package web

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

// A domain missing here would have no filter chip, and its failures would show
// without a name.
func TestGeneratedDomainsCoverEverySource(t *testing.T) {
	js := modelJS()
	for i, src := range model.AllSources() {
		want := fmt.Sprintf("    %q: {id: %q, label: %q, rank: %d, presence: %t, optin: %t},", src.String(), src.String(), src.Label(), i, src.PresenceGated(), src.OptIn())
		if src.Label() == "" {
			t.Errorf("%q (%d) reaches the dashboard with no label", src.String(), int(src))
			continue
		}
		if !strings.Contains(js, want) {
			t.Errorf("/model.js is missing %s", strings.TrimSpace(want))
		}
	}
	// Guards against a generator that writes nothing.
	if n := strings.Count(js, "{id: "); n != len(model.AllSources()) {
		t.Fatalf("/model.js declares %d domain entries for %d domains", n, len(model.AllSources()))
	}
}

func TestGeneratedModelCoversEveryEnum(t *testing.T) {
	js := modelJS()

	for i, s := range model.AllSeverities() {
		want := fmt.Sprintf("    %q: {name: %q, abbr: %q, rank: %d},", s.String(), s.String(), s.Abbr(), i)
		if !strings.Contains(js, want) {
			t.Errorf("/model.js is missing severity %s", strings.TrimSpace(want))
		}
	}
	for i, r := range model.AllRemediationKinds() {
		want := fmt.Sprintf("    %q: {name: %q, label: %q, fixable: %t, auto: %t, rank: %d, action: %d},",
			r.String(), r.String(), r.Label(), r.IsFixable(), r == model.RemediationAuto, i, r.ActionRank())
		if !strings.Contains(js, want) {
			t.Errorf("/model.js is missing remediation %s", strings.TrimSpace(want))
		}
	}
	for _, s := range model.AllScanStates() {
		want := fmt.Sprintf("    %q: {name: %q, ran: %t, complete: %t},",
			s.String(), s.String(), s.Ran(), s.Complete())
		if !strings.Contains(js, want) {
			t.Errorf("/model.js is missing scan state %s", strings.TrimSpace(want))
		}
	}

	// Best first, because the page takes the first floor the score clears.
	var floors []int
	for _, b := range model.Bands() {
		want := fmt.Sprintf("    {name: %q, min: %d, cls: %q, verdict: %q},",
			b.String(), b.Min(), bandClass(b), b.Verdict())
		if !strings.Contains(js, want) {
			t.Errorf("/model.js is missing band %s", strings.TrimSpace(want))
		}
		floors = append(floors, int(b.Min()))
		if bandClass(b) == "b-na" {
			t.Errorf("band %v has no meter class", b)
		}
		if b.Verdict() == "unscored" {
			t.Errorf("band %v has no verdict phrase", b)
		}
	}
	for i := 1; i < len(floors); i++ {
		if floors[i] >= floors[i-1] {
			t.Errorf("bands are not emitted best-first: floor %d follows %d", floors[i], floors[i-1])
		}
	}

	assertDistinctStrings(t, "band class", model.Bands(), bandClass)
	assertDistinctStrings(t, "band verdict", model.Bands(), model.Band.Verdict)

	for _, tc := range []struct {
		what string
		want int
	}{
		{"abbr:", len(model.AllSeverities())},
		{"fixable:", len(model.AllRemediationKinds())},
		{"complete:", len(model.AllScanStates())},
		{"verdict:", len(model.Bands())},
	} {
		if n := strings.Count(js, tc.what); n != tc.want {
			t.Errorf("/model.js declares %d %q entries, want %d", n, tc.what, tc.want)
		}
	}
}

func assertDistinctStrings[T comparable](t *testing.T, what string, vals []T, name func(T) string) {
	t.Helper()
	seen := map[string]T{}
	for _, v := range vals {
		n := name(v)
		if prev, dup := seen[n]; dup {
			t.Errorf("%s: %v and %v share %q", what, prev, v, n)
		}
		seen[n] = v
	}
}

func TestModelScriptIsServedAndReferenced(t *testing.T) {
	s, _ := testServer(t)
	rec := serve(s, authed(s, localRequest(http.MethodGet, "/model.js", nil)))
	if rec.Code != http.StatusOK {
		t.Fatalf("/model.js returned %d", rec.Code)
	}
	// A script served as anything else is refused by the browser.
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/javascript") {
		t.Errorf("/model.js Content-Type = %q, want text/javascript", ct)
	}
	if !strings.Contains(rec.Body.String(), "window.HOSTVEIL_MODEL") {
		t.Errorf("/model.js does not define window.HOSTVEIL_MODEL:\n%s", rec.Body)
	}

	index := readAsset(t, "index.html")
	if !strings.Contains(index, `src="/model.js"`) {
		t.Error("index.html does not load /model.js")
	}
}

// Each entry is the shape a hand-written copy of a generated table would have.
// Such a copy renders without error while it falls behind the model.
func TestAppJSHasNoMirroredTables(t *testing.T) {
	js := readAsset(t, "app.js")

	for _, tc := range []struct{ shape, what string }{
		{`1: "Container"`, "a domain table"},
		{`container: "Container"`, "an axis-label table"},
		{severityArrayLiteral(model.Severity.String), "a severity name table"},
		{severityArrayLiteral(model.Severity.Abbr), "a severity abbreviation table"},
		{`"Unclassified", "Auto"`, "a remediation label table"},
		{`>= 80 ?`, "the score band thresholds"},
		{`SCAN_DONE = `, "the scan-state ordinals"},
		{`REM_AUTO = `, "the remediation ordinals"},
		// Enums are names on the wire. Subtracting two gives NaN, and
		// Array.sort then leaves the order it found.
		{`a.severity - b.severity`, "an arithmetic severity sort"},
		{`a.source - b.source`, "an arithmetic domain sort"},
	} {
		if strings.Contains(js, tc.shape) {
			t.Errorf("app.js has %s again (%s); it must read window.HOSTVEIL_MODEL", tc.what, tc.shape)
		}
	}
}

// severityArrayLiteral renders the severities as a JavaScript array literal.
func severityArrayLiteral(of func(model.Severity) string) string {
	parts := make([]string, 0, len(model.AllSeverities()))
	for _, s := range model.AllSeverities() {
		parts = append(parts, fmt.Sprintf("%q", of(s)))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}
