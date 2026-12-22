package docs

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The interface fixtures are drawn into published screenshots, so a finding ID in
// one is a claim about what Hostveil reports.
func TestEveryFindingIDInAFixtureIsOneHostveilCanReport(t *testing.T) {
	real := map[string]bool{}
	for _, id := range emittedFindingIDs(t) {
		real[id] = true
	}
	if len(real) < 20 {
		t.Fatalf("harvested only %d finding IDs from internal/check; the harvest is broken, "+
			"and a broken harvest makes this test pass on anything", len(real))
	}

	for _, hit := range fixtureFindingIDs(t) {
		if real[hit.id] {
			continue
		}
		t.Errorf("%s:%d names the finding %q, which no checker constructs.\n"+
			"  This fixture is drawn into a published screenshot, so the ID is a claim about\n"+
			"  what Hostveil reports. Use an ID from internal/check, or teach a checker to\n"+
			"  emit this one.", hit.file, hit.line, hit.id)
	}
}

type fixtureHit struct {
	file string
	line int
	id   string
}

// fixtureIDPattern matches a namespaced finding ID anywhere in a line, in a Go
// string literal or in the ANSI capture a screenshot is rendered from.
var fixtureIDPattern = regexp.MustCompile(`\b(` + sourceAlternation() + `)\.[a-z0-9][a-z0-9.\-]*`)

// notAFindingID rejects a filename whose stem is a domain name, such as the
// compose.yml in docker-compose.yml.
func notAFindingID(id string) bool {
	ext := id[strings.LastIndex(id, ".")+1:]
	return slices.Contains([]string{"yml", "yaml", "json", "json5", "conf", "sh", "go", "png", "ans"}, ext)
}

// fixtureRoots are the trees whose fixtures reach a reader: internal/ui builds
// the screenshots, and scripts/ draws the social preview card.
var fixtureRoots = []string{
	filepath.Join("internal", "ui"),
	"scripts",
}

func fixtureFindingIDs(t *testing.T) []fixtureHit {
	t.Helper()
	var out []fixtureHit
	for _, r := range fixtureRoots {
		out = append(out, walkForFindingIDs(t, filepath.Join(repoRoot(t), r))...)
	}
	if len(out) == 0 {
		t.Fatal("no finding IDs found in any fixture tree; the fixtures build the " +
			"screenshots from findings, so finding none means this test is looking in the wrong place")
	}
	return out
}

func walkForFindingIDs(t *testing.T, root string) []fixtureHit {
	t.Helper()
	var out []fixtureHit
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !slices.Contains([]string{".go", ".ans", ".json", ".py"}, filepath.Ext(path)) {
			return nil
		}
		// The translation catalogs hold prose with paths in it (/etc/sysctl.d).
		// TestEveryFindingIsTranslated checks their finding keys.
		if filepath.Base(filepath.Dir(path)) == "i18n" {
			return nil
		}
		body, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		rel, rerr := filepath.Rel(repoRoot(t), path)
		if rerr != nil {
			return rerr
		}
		for i, line := range strings.Split(string(body), "\n") {
			for _, id := range fixtureIDPattern.FindAllString(line, -1) {
				if notAFindingID(id) {
					continue
				}
				out = append(out, fixtureHit{file: filepath.ToSlash(rel), line: i + 1, id: id})
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
