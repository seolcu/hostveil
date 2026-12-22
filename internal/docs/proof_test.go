package docs

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/fix/fixtest"
	"github.com/seolcu/hostveil/internal/model"
)

// Figures about the program are held to the code. A page marks one with `<td
// data-counted="findings.fixable">`, and the READMEs carry a sentence built from
// the same quantities.
var countedCell = regexp.MustCompile(`<[^<>]*data-counted="([^"]+)"[^<>]*>([^<]*)<`)

// counts derives every publishable quantity from the code that owns it.
func counts(t *testing.T) map[string]int {
	t.Helper()

	ids := emittedFindingIDs(t)
	registry := fix.Default()

	var fixable, auto, review int
	// Build reports the kind a user is shown, except where it depends on the
	// finding (see dependsOnFinding in cmd/sitegen/counts.go).
	checkerReview := map[string]bool{
		"agent.exec-unrestricted": true,
	}
	for _, id := range ids {
		fx, ok, err := registry.Build(fixtest.Finding(id))
		if err != nil || !ok {
			continue
		}
		fixable++
		kind := fx.EffectiveKind()
		if checkerReview[id] && kind < model.RemediationReview {
			kind = model.RemediationReview
		}
		switch kind {
		case model.RemediationAuto:
			auto++
		case model.RemediationReview:
			review++
		}
	}

	return map[string]int{
		"findings.total":   len(ids),
		"findings.fixable": fixable,
		"findings.auto":    auto,
		"findings.review":  review,
		"findings.manual":  len(ids) - fixable,
		"domains.total":    len(model.AllSources()),
		"fuzz.targets":     len(fuzzTargets(t)),
	}
}

// A harvest that finds nothing would publish "0 findings" and pass.
func TestTheCountsAreNotAccidentallyZero(t *testing.T) {
	for name, n := range counts(t) {
		if n == 0 {
			t.Errorf("%s counted 0; either the harvester broke or the claim is not worth "+
				"publishing; both fail here before reaching a page", name)
		}
	}
}

func TestEveryPublishedCountIsComputedFromTheCode(t *testing.T) {
	want := counts(t)
	var seen int

	for _, page := range countedPages() {
		for _, c := range countedCell.FindAllStringSubmatch(readRepoFile(t, page), -1) {
			key, shown := c[1], strings.TrimSpace(c[2])
			n, ok := want[key]
			if !ok {
				t.Errorf("%s: data-counted=%q is not a quantity counts() knows how to "+
					"compute, so nothing checks it", page, key)
				continue
			}
			seen++
			if shown != strconv.Itoa(n) {
				t.Errorf("%s says %q for %s, and the code says %d", page, shown, key, n)
			}
		}
	}
	if seen == 0 {
		t.Error("no page carries a data-counted cell, so this test proves nothing")
	}
}

func countedPages() []string {
	return []string{
		filepath.Join("cmd", "sitegen", "content", "en", "docs", "checks.html"),
		filepath.Join("cmd", "sitegen", "content", "ko", "docs", "checks.html"),
		filepath.Join("cmd", "sitegen", "content", "en", "docs", "faq.html"),
		filepath.Join("cmd", "sitegen", "content", "ko", "docs", "faq.html"),
	}
}

// countClaim is one sentence a README makes, with the figures left as %s. It is
// matched verbatim, so the sentence around a right number is checked too.
type countClaim struct {
	file   string
	what   string
	keys   []string
	phrase string
}

func publishedCountClaims() []countClaim {
	return []countClaim{
		{
			file:   "README.md",
			what:   "how much of what it finds it can also fix",
			keys:   []string{"findings.total", "findings.fixable", "findings.auto", "findings.review"},
			phrase: "%s findings across those domains. %s of them carry a fix: Hostveil applies %s unattended and %s only after you have read the diff",
		},
		{
			file:   "README.ko.md",
			what:   "how much of what it finds it can also fix",
			keys:   []string{"findings.total", "findings.fixable", "findings.auto", "findings.review"},
			phrase: "이 영역들에서 발견 항목 %s개를 보고할 수 있습니다. 그중 %s개에 수정이 붙어 있습니다. %s개는 무인으로 적용하고, %s개는 차이를 읽은 뒤에만 적용합니다",
		},
		{
			file:   "README.md",
			what:   "how many fuzz targets run nightly",
			keys:   []string{"fuzz.targets"},
			phrase: "%s fuzz targets",
		},
		{
			file:   "README.ko.md",
			what:   "how many fuzz targets run nightly",
			keys:   []string{"fuzz.targets"},
			phrase: "퍼즈 타깃 %s개",
		},
	}
}

func TestEveryReadmeCountClaimIsComputedFromTheCode(t *testing.T) {
	want := counts(t)

	for _, c := range publishedCountClaims() {
		phrase := c.phrase
		for _, k := range c.keys {
			n, ok := want[k]
			if !ok {
				t.Fatalf("%s: counts() has no %q", c.file, k)
			}
			phrase = strings.Replace(phrase, "%s", strconv.Itoa(n), 1)
		}
		if !strings.Contains(normalizeSpace(readRepoFile(t, c.file)), normalizeSpace(phrase)) {
			t.Errorf("%s does not state %s the way the code counts it.\n  want the phrase: %s",
				c.file, c.what, phrase)
		}
	}
}

// A claim may wrap wherever the file wants it to.
var spaceRun = regexp.MustCompile(`\s+`)

func normalizeSpace(s string) string { return spaceRun.ReplaceAllString(s, " ") }
