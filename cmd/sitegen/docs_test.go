package main

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/fix/fixtest"
	"github.com/seolcu/hostveil/internal/model"
)

// The docs restate axis weights, fix kinds and enum names. These tests hold them
// to the code.

var (
	// <tr><td><code>compose.ds016</code></td>…<td>Manual</td></tr>
	findingRow = regexp.MustCompile(`<tr><td><code>([a-z0-9.\-]+)</code></td>.*?<td>([^<]*)</td></tr>`)
	// A whole-cell number, so the severity-share table ("1/2 of what remains")
	// cannot match.
	weightRow = regexp.MustCompile(`<tr><td>([^<]+)</td><td>(\d+)</td></tr>`)
	// <span class="sev high">HIGH</span>
	severityChip = regexp.MustCompile(`<span class="sev ([a-z\-]+)">([^<]*)</span>`)
)

// docLangs are the content trees that must agree with the code and with
// each other.
var docLangs = []string{"en", "ko"}

func checksPage(t *testing.T, lang string) string { return docsPage(t, lang, "checks") }

func docsPage(t *testing.T, lang, slug string) string {
	t.Helper()
	b, err := assets.ReadFile("content/" + lang + "/docs/" + slug + ".html")
	if err != nil {
		t.Fatalf("read %s %s page: %v", lang, slug, err)
	}
	return string(b)
}

// A kind less cautious than the registered fix would promise unattended
// application of something the user has to approve.
func TestDocumentedFixKindsMatchTheRegistry(t *testing.T) {
	registry := fix.Default()
	for _, lang := range docLangs {
		rows := findingRow.FindAllStringSubmatch(checksPage(t, lang), -1)
		if len(rows) == 0 {
			t.Fatalf("%s: no finding rows parsed; the table markup changed", lang)
		}
		for _, row := range rows {
			id, col := row[1], row[2]
			documented, known := kindInDocs[col]
			if !known {
				t.Errorf("%s: finding %s has unrecognised fix column %q", lang, id, col)
				continue
			}
			if documented.IsFixable() != registry.Has(id) {
				t.Errorf("%s: docs list %s as %q but a fix is registered=%v; a UI would %s",
					lang, id, col, registry.Has(id),
					map[bool]string{true: "show no button where the docs promise one", false: "show a button the docs deny"}[documented.IsFixable()])
				continue
			}
			if !registry.Has(id) {
				continue
			}

			// EffectiveKind: an Auto-shaped fix that runs a command reaches the
			// user as Review.
			fx, ok, err := registry.Build(fixtest.Finding(id))
			if err != nil || !ok {
				t.Errorf("%s: cannot build %s to check its documented kind: ok=%v err=%v", lang, id, ok, err)
				continue
			}
			switch effective := fx.EffectiveKind(); {
			case documented < effective:
				t.Errorf("%s: docs list %s as %q, but the registered fix resolves to %v; "+
					"the column is less cautious than the fix a user is handed",
					lang, id, col, effective)
			case documented > effective:
				if _, ok := dependsOnFinding[id]; !ok {
					t.Errorf("%s: docs list %s as %q while the registry shapes it %v; "+
						"if the kind depends on the finding, say so in dependsOnFinding; "+
						"otherwise the column is wrong", lang, id, col, effective)
				}
			}
		}
	}
}

// An entry the registry has caught up with would hide a later mismatch.
func TestNoStaleDependsOnFindingEntries(t *testing.T) {
	registry := fix.Default()
	for _, lang := range docLangs {
		documented := map[string]model.RemediationKind{}
		for _, row := range findingRow.FindAllStringSubmatch(checksPage(t, lang), -1) {
			if k, ok := kindInDocs[row[2]]; ok {
				documented[row[1]] = k
			}
		}
		for id := range dependsOnFinding {
			doc, listed := documented[id]
			if !listed {
				t.Errorf("%s: dependsOnFinding lists %s but the checks table does not", lang, id)
				continue
			}
			fx, ok, err := registry.Build(fixtest.Finding(id))
			if err != nil || !ok {
				t.Errorf("%s: dependsOnFinding lists %s but it has no buildable fix: ok=%v err=%v", lang, id, ok, err)
				continue
			}
			if doc <= fx.EffectiveKind() {
				t.Errorf("%s: %s is no longer documented stricter than its fix (%v vs %v); drop the "+
					"dependsOnFinding entry so the exact check applies again", lang, id, doc, fx.EffectiveKind())
			}
		}
	}
}

// A scored empty report carries each axis's cap as MaxPenalty.
func TestDocumentedAxisWeightsMatchTheCode(t *testing.T) {
	var caps []int
	for _, ax := range model.ScoreReport(nil, nil).Axes {
		caps = append(caps, ax.MaxPenalty)
	}
	slices.Sort(caps)

	for _, lang := range docLangs {
		var documented []int
		for _, row := range weightRow.FindAllStringSubmatch(checksPage(t, lang), -1) {
			n, err := strconv.Atoi(row[2])
			if err != nil {
				continue
			}
			documented = append(documented, n)
		}
		slices.Sort(documented)
		if !slices.Equal(documented, caps) {
			t.Errorf("%s: documented axis weights %v, code has %v", lang, documented, caps)
		}
	}
}

// Users write `jq` filters against these names.
func TestTheDocumentedJSONValuesAreTheOnesTheModelEmits(t *testing.T) {
	for _, lang := range docLangs {
		page := docsPage(t, lang, "cli")
		for _, want := range jsonEnumNames() {
			if !strings.Contains(page, "<code>"+want+"</code>") {
				t.Errorf("%s cli reference does not list %q as a `scan --json` value, "+
					"and the encoder emits it", lang, want)
			}
		}
		// Names from older releases are still read from saved snapshots, but
		// never written.
		for _, gone := range []string{"exposed", "weak", "hardening", "critical"} {
			if strings.Contains(page, "<code>"+gone+"</code>") {
				t.Errorf("%s cli reference still documents %q as a `scan --json` value; "+
					"Hostveil reads that name but has not written it since it was renamed", lang, gone)
			}
		}
	}
}

// jsonEnumNames is every name the enumerated fields of `scan --json` can hold.
func jsonEnumNames() []string {
	var out []string
	for _, s := range model.AllSeverities() {
		out = append(out, s.String())
	}
	for _, k := range model.AllRemediationKinds() {
		if k == model.RemediationUnset {
			continue // never reaches a validated finding
		}
		out = append(out, k.String())
	}
	return out
}

// A chip naming a level that does not exist renders as unstyled text and raises
// no error.
func TestEverySeverityChipNamesARealLevel(t *testing.T) {
	known := map[string]bool{}
	for _, s := range model.AllSeverities() {
		known[s.String()] = true
	}
	for _, lang := range docLangs {
		chips := severityChip.FindAllStringSubmatch(checksPage(t, lang)+docsPage(t, lang, "scoring"), -1)
		if len(chips) == 0 {
			t.Fatalf("%s: no severity chips parsed; the markup changed", lang)
		}
		for _, c := range chips {
			class, text := c[1], c[2]
			if !known[class] {
				t.Errorf("%s: severity chip has class %q, which is not one of %v; "+
					"site/docs.css styles the levels by name, so this renders unstyled",
					lang, class, model.AllSeverities())
				continue
			}
			if !strings.EqualFold(text, class) {
				t.Errorf("%s: severity chip is styled %q but reads %q", lang, class, text)
			}
		}
	}
}

// findingRef matches a finding ID cited in prose, wherever it appears.
var findingRef = func() *regexp.Regexp {
	names := make([]string, 0, len(model.AllSources()))
	for _, s := range model.AllSources() {
		names = append(names, regexp.QuoteMeta(s.String()))
	}
	return regexp.MustCompile(`<code>((?:` + strings.Join(names, "|") + `)\.[a-z0-9.\-]+)</code>`)
}()

func missing(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

// A finding ID that was renamed or retired must not stay in a worked example.
func TestProseCitesOnlyRealFindings(t *testing.T) {
	documented := map[string]bool{}
	for _, row := range findingRow.FindAllStringSubmatch(checksPage(t, "en"), -1) {
		documented[row[1]] = true
	}
	// sysctl.d is a directory, spelled the same way.
	notAFinding := map[string]bool{"sysctl.d": true}

	for _, lang := range docLangs {
		for _, slug := range []string{"fixing", "scoring"} {
			for _, m := range findingRef.FindAllStringSubmatch(docsPage(t, lang, slug), -1) {
				if notAFinding[m[1]] || documented[m[1]] {
					continue
				}
				t.Errorf("%s: the %s page argues from %s, which the checks table does not list", lang, slug, m[1])
			}
		}
	}
}

// capTableRow matches a row of the scoring page's cap table: an axis label, its
// cap, and an argument cell.
var capTableRow = regexp.MustCompile(`<tr><td>([^<]+)</td><td>(\d+)</td><td>`)

// weightRow does not match this table, because these rows have a third cell. The
// table is found by its id, because the funding tables on the same page also have
// a number in the middle column.
func TestScoringPageCapsMatchTheCode(t *testing.T) {
	var want []int
	total := 0
	for _, ax := range model.ScoreReport(nil, nil).Axes {
		want = append(want, ax.MaxPenalty)
		total += ax.MaxPenalty
	}
	slices.Sort(want)

	for _, lang := range docLangs {
		page := docsPage(t, lang, "scoring")
		start := strings.Index(page, `id="cap-table"`)
		if start < 0 {
			t.Fatalf("%s: the scoring page has no cap table (looked for id=\"cap-table\")", lang)
		}
		table := page[start:]
		if end := strings.Index(table, "</table>"); end >= 0 {
			table = table[:end]
		}

		var got []int
		for _, row := range capTableRow.FindAllStringSubmatch(table, -1) {
			n, err := strconv.Atoi(row[2])
			if err != nil {
				continue
			}
			got = append(got, n)
		}
		slices.Sort(got)

		if !strings.Contains(table, ">"+strconv.Itoa(total)+"<") {
			t.Errorf("%s: the scoring page's cap table does not state the total %d", lang, total)
		}
		var caps []int
		for _, n := range got {
			if n != total {
				caps = append(caps, n)
			}
		}
		if !slices.Equal(caps, want) {
			t.Errorf("%s: the scoring page documents axis weights %v, the code has %v", lang, caps, want)
		}
	}
}

// The sidebar comes from the manifest and lists every page in both languages.
func TestBothLanguagesHaveEveryDocsPage(t *testing.T) {
	pages := map[string][]string{}
	for _, lang := range docLangs {
		entries, err := assets.ReadDir("content/" + lang + "/docs")
		if err != nil {
			t.Fatalf("read %s docs dir: %v", lang, err)
		}
		for _, e := range entries {
			pages[lang] = append(pages[lang], e.Name())
		}
		slices.Sort(pages[lang])
	}
	if !slices.Equal(pages["en"], pages["ko"]) {
		t.Errorf("the language trees hold different pages:\n en only: %v\n ko only: %v",
			missing(pages["en"], pages["ko"]), missing(pages["ko"], pages["en"]))
	}
}
