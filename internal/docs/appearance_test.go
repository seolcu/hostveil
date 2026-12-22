package docs

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/glyph"
	"github.com/seolcu/hostveil/internal/ui/theme"
)

// appearanceDocs are the files that name the color themes and symbol sets, source
// and generated.
func appearanceDocs(t *testing.T) map[string]string {
	t.Helper()
	paths := []string{
		"README.md",
		"README.ko.md",
		filepath.Join("cmd", "hostveil", "main.go"),
	}
	for _, lang := range []string{"en", "ko"} {
		for _, page := range []string{"interfaces.html", "cli.html"} {
			paths = append(paths,
				filepath.Join("cmd", "sitegen", "content", lang, "docs", page),
				filepath.Join("site", langDir(lang), "docs", page))
		}
	}
	out := make(map[string]string, len(paths))
	for _, p := range paths {
		out[p] = readRepoFile(t, p)
	}
	return out
}

// A user types these IDs after --theme and --glyphs.
func TestDocumentedAppearanceIDsMatchTheRegistries(t *testing.T) {
	for path, body := range appearanceDocs(t) {
		for _, id := range theme.IDs() {
			if !strings.Contains(body, id) {
				t.Errorf("%s does not name the %q theme", path, id)
			}
		}
		for _, id := range glyph.IDs() {
			if !strings.Contains(body, id) {
				t.Errorf("%s does not name the %q symbol set", path, id)
			}
		}
	}
}

// The table in docs/DEVELOPMENT.md must list every registered theme with its
// current Ink and Bone, and no removed one.
func TestDevelopmentDocThemeTableMatchesTheRegistry(t *testing.T) {
	body := readRepoFile(t, filepath.Join("docs", "DEVELOPMENT.md"))
	rowRe := regexp.MustCompile("(?m)^\\|\\s*`([a-z0-9-]+)`(?:\\s*\\(default\\))?\\s*\\|\\s*`(#[0-9a-fA-F]{6})`\\s*\\|\\s*`(#[0-9a-fA-F]{6})`\\s*\\|$")
	rows := rowRe.FindAllStringSubmatch(body, -1)
	if len(rows) == 0 {
		t.Fatal("could not parse the theme table in docs/DEVELOPMENT.md")
	}

	want := map[string]theme.Theme{}
	for _, p := range theme.All() {
		want[p.ID] = p
	}
	seen := map[string]bool{}
	for _, r := range rows {
		id, bg, fg := r[1], r[2], r[3]
		p, ok := want[id]
		if !ok {
			t.Errorf("docs/DEVELOPMENT.md lists removed theme %q", id)
			continue
		}
		seen[id] = true
		if !strings.EqualFold(bg, p.Palette.Ink) {
			t.Errorf("docs/DEVELOPMENT.md theme %q BG = %s, want %s", id, bg, p.Palette.Ink)
		}
		if !strings.EqualFold(fg, p.Palette.Bone) {
			t.Errorf("docs/DEVELOPMENT.md theme %q FG = %s, want %s", id, fg, p.Palette.Bone)
		}
	}
	for id := range want {
		if !seen[id] {
			t.Errorf("docs/DEVELOPMENT.md theme table is missing %q", id)
		}
	}
}
