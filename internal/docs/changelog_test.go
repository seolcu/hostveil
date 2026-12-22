package docs

import (
	"regexp"
	"testing"
)

var changelogVersion = regexp.MustCompile(`(?m)^## \[(\d+\.\d+\.\d+)\]`)

// koChangelogStartsAt is the first release written up in Korean. Older ones are
// English only.
const koChangelogStartsAt = "3.20.1"

// A release written up in one language looks like an empty release in the other.
func TestBothChangelogsCoverTheSameReleases(t *testing.T) {
	en := changelogVersions(t, "CHANGELOG.md")
	ko := changelogVersions(t, "CHANGELOG.ko.md")

	if len(en) == 0 || len(ko) == 0 {
		t.Fatalf("a changelog with no version headings: en=%d ko=%d", len(en), len(ko))
	}
	// Both files are newest first.
	if en[0] != ko[0] {
		t.Errorf("the newest release is %s in CHANGELOG.md and %s in CHANGELOG.ko.md.\n"+
			"  A release written up in one language only ships as though it had nothing to say\n"+
			"  in the other, and there is no later moment that catches it.", en[0], ko[0])
	}

	inEN := map[string]bool{}
	for _, v := range en {
		inEN[v] = true
	}
	for _, v := range ko {
		if !inEN[v] {
			t.Errorf("CHANGELOG.ko.md has an entry for %s and CHANGELOG.md does not", v)
		}
	}

	inKO := map[string]bool{}
	for _, v := range ko {
		inKO[v] = true
	}
	for _, v := range en {
		if v == koChangelogStartsAt {
			break // everything older is English-only
		}
		if !inKO[v] {
			t.Errorf("CHANGELOG.md has an entry for %s and CHANGELOG.ko.md does not.\n"+
				"  Korean coverage starts at %s; every release from there on needs both.",
				v, koChangelogStartsAt)
		}
	}
}

func changelogVersions(t *testing.T, path string) []string {
	t.Helper()
	var out []string
	for _, m := range changelogVersion.FindAllStringSubmatch(readRepoFile(t, path), -1) {
		out = append(out, m[1])
	}
	return out
}
