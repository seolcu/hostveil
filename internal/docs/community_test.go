// The community-health files are read by GitHub and by people, never by the
// compiler, so they go stale silently, with the extra hazard
// that GitHub degrades a malformed file instead of rejecting it. An issue
// form with a YAML error falls back to a blank editor, which silently reopens
// the exact hole `blank_issues_enabled: false` exists to close: security
// reports arriving as public issues. Check what is mechanical, never the prose.
package docs

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestIssueFormsAreWellFormed pins what GitHub requires of an issue
// form: parseable YAML, a name and description, and a non-empty body whose
// every element declares a type. Anything less renders as a broken template
// chooser with no error surfaced to anyone.
func TestIssueFormsAreWellFormed(t *testing.T) {
	dir := filepath.Join(repoRoot(t), ".github", "ISSUE_TEMPLATE")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}

	forms := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}

		if name == "config.yml" || name == "config.yaml" {
			var cfg struct {
				BlankIssuesEnabled *bool `yaml:"blank_issues_enabled"`
				ContactLinks       []struct {
					Name  string `yaml:"name"`
					URL   string `yaml:"url"`
					About string `yaml:"about"`
				} `yaml:"contact_links"`
			}
			if err := yaml.Unmarshal(raw, &cfg); err != nil {
				t.Errorf("%s does not parse: %v", name, err)
				continue
			}
			// The explicit false is why the file exists: blank issues are
			// how a vulnerability report ends up public.
			if cfg.BlankIssuesEnabled == nil || *cfg.BlankIssuesEnabled {
				t.Errorf("%s must set blank_issues_enabled: false", name)
			}
			if len(cfg.ContactLinks) == 0 {
				t.Errorf("%s routes nowhere: no contact_links", name)
			}
			for i, l := range cfg.ContactLinks {
				if l.Name == "" || l.URL == "" || l.About == "" {
					t.Errorf("%s contact link %d is missing name, url, or about", name, i)
				}
			}
			continue
		}

		forms++
		var form struct {
			Name        string `yaml:"name"`
			Description string `yaml:"description"`
			Body        []struct {
				Type       string `yaml:"type"`
				ID         string `yaml:"id"`
				Attributes struct {
					Options []any `yaml:"options"`
				} `yaml:"attributes"`
			} `yaml:"body"`
		}
		if err := yaml.Unmarshal(raw, &form); err != nil {
			t.Errorf("%s does not parse: %v", name, err)
			continue
		}
		if form.Name == "" || form.Description == "" {
			t.Errorf("%s needs both a name and a description to appear in the chooser", name)
		}
		if len(form.Body) == 0 {
			t.Errorf("%s has no body elements", name)
		}
		validTypes := map[string]bool{
			"markdown": true, "textarea": true, "input": true,
			"dropdown": true, "checkboxes": true,
		}
		seenIDs := map[string]bool{}
		for i, el := range form.Body {
			if !validTypes[el.Type] {
				t.Errorf("%s body element %d declares unknown type %q", name, i, el.Type)
				continue
			}
			if el.Type != "markdown" {
				if el.ID != "" {
					if seenIDs[el.ID] {
						t.Errorf("%s body element %d reuses id %q", name, i, el.ID)
					}
					seenIDs[el.ID] = true
				}
				if (el.Type == "dropdown" || el.Type == "checkboxes") && len(el.Attributes.Options) == 0 {
					t.Errorf("%s body element %d (%s) declares no options", name, i, el.Type)
				}
			}
		}
	}
	if forms == 0 {
		t.Fatal("no issue forms found, if they moved, move this test's directory too")
	}
}

// TestCitationFileMatchesTheRepo keeps CITATION.cff accurate about the things
// the repo already states elsewhere: the module path names the repository,
// and LICENSE names the license. A citation pointing at a renamed repo or
// claiming the wrong license is worse than none.
func TestCitationFileMatchesTheRepo(t *testing.T) {
	var cff struct {
		CFFVersion     string `yaml:"cff-version"`
		Title          string `yaml:"title"`
		RepositoryCode string `yaml:"repository-code"`
		License        string `yaml:"license"`
		Authors        []any  `yaml:"authors"`
	}
	if err := yaml.Unmarshal([]byte(readRepoFile(t, "CITATION.cff")), &cff); err != nil {
		t.Fatalf("CITATION.cff does not parse: %v", err)
	}
	if cff.CFFVersion == "" {
		t.Error("CITATION.cff declares no cff-version, so GitHub will not offer the cite button")
	}
	if cff.Title == "" || len(cff.Authors) == 0 {
		t.Error("CITATION.cff needs a title and at least one author to be a citation")
	}

	m := regexp.MustCompile(`(?m)^module\s+(\S+)`).FindStringSubmatch(readRepoFile(t, "go.mod"))
	if m == nil {
		t.Fatal("go.mod has no module line")
	}
	if !strings.Contains(cff.RepositoryCode, m[1]) {
		t.Errorf("CITATION.cff points at %q, but the module is %q", cff.RepositoryCode, m[1])
	}

	// LICENSE is the GPL text; its title line is enough to anchor the SPDX
	// family without parsing the whole document.
	if !strings.Contains(readRepoFile(t, "LICENSE"), "GNU GENERAL PUBLIC LICENSE") ||
		!strings.HasPrefix(cff.License, "GPL-3.0") {
		t.Errorf("CITATION.cff says license %q, which does not match LICENSE", cff.License)
	}
}

var (
	mdImage    = regexp.MustCompile(`!\[[^\]]*\]\(([^)\s]+)`)
	htmlImage  = regexp.MustCompile(`<img[^>]+src="([^"]+)"`)
	htmlSource = regexp.MustCompile(`<source[^>]+srcset="([^"]+)"`)
	mdLink     = regexp.MustCompile(`[^!]\[[^\]]*\]\(([^)\s]+)`)
)

// TestReadmeLocalReferencesExist checks that every repo-relative image and
// link across the repository markdown docs resolves. The hero screenshot is
// the first thing the project page shows, and a moved PNG turns it into a
// broken-image icon with no CI signal.
func TestReadmeLocalReferencesExist(t *testing.T) {
	root := repoRoot(t)
	docs := []struct {
		path    string
		minRefs int
	}{
		{"README.md", 3},
		{"README.ko.md", 3},
		{filepath.Join("docs", "DEVELOPMENT.md"), 2},
		{"CONTRIBUTING.md", 0},
		{"SECURITY.md", 0},
		{filepath.Join("demo", "README.md"), 0},
	}
	for _, doc := range docs {
		body := readRepoFile(t, doc.path)
		base := filepath.Dir(filepath.Join(root, doc.path))

		var refs []string
		for _, re := range []*regexp.Regexp{mdImage, htmlImage, htmlSource, mdLink} {
			for _, m := range re.FindAllStringSubmatch(body, -1) {
				target := m[1]
				if strings.Contains(target, "://") || strings.HasPrefix(target, "#") || strings.HasPrefix(target, "mailto:") {
					continue
				}
				target, _, _ = strings.Cut(target, "#")
				if target == "" {
					continue
				}
				refs = addUnique(refs, target)
			}
		}
		if len(refs) < doc.minRefs {
			t.Fatalf("only %d local references extracted from %s (%v); extraction is broken", len(refs), doc.path, refs)
		}
		for _, ref := range refs {
			if _, err := os.Stat(filepath.Join(base, ref)); err != nil {
				t.Errorf("%s references %q, which does not exist", doc.path, ref)
			}
		}
	}
}

// TestCitationKeywordsAreTopicShaped.
//
// CITATION.cff's keywords are also the repository's GitHub topics. That is not
// a coincidence being documented after the fact: the topic list lives on
// GitHub, where nothing in this repository can hold it, and a list with no
// owner anywhere is the shape everything else in internal/docs exists to
// prevent. This file is the owner.
//
// What can be checked locally is whether GitHub would accept each entry:
// lowercase, digits and hyphens only, 50 characters at most, not starting or
// ending with a hyphen. A keyword that fails those is silently dropped when
// the topics are applied, so the repository would carry fewer topics than the
// list says and nothing would report it.
//
// What cannot be checked here is whether the topics on GitHub match.
// Applying them needs a token with repo scope, and a workflow holding one
// permanently to automate a change made about once a year is a worse trade
// than doing it by hand. The gap is stated here.
func TestCitationKeywordsAreTopicShaped(t *testing.T) {
	var keywords []string
	inList := false
	for _, line := range strings.Split(readRepoFile(t, "CITATION.cff"), "\n") {
		switch {
		case strings.HasPrefix(line, "keywords:"):
			inList = true
		case inList && strings.HasPrefix(line, "  - "):
			keywords = append(keywords, strings.TrimSpace(strings.TrimPrefix(line, "  - ")))
		case inList && line != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "#"):
			inList = false
		}
	}
	if len(keywords) < 5 {
		t.Fatalf("parsed %d keywords out of CITATION.cff; the extraction is broken", len(keywords))
	}
	if len(keywords) > 20 {
		t.Errorf("CITATION.cff lists %d keywords; GitHub accepts at most 20 repository topics", len(keywords))
	}

	ok := regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,48}[a-z0-9]$`)
	seen := map[string]bool{}
	for _, k := range keywords {
		if !ok.MatchString(k) {
			t.Errorf("keyword %q is not a shape GitHub accepts as a topic (lowercase letters, "+
				"digits and hyphens, 50 characters, no leading or trailing hyphen); it would be "+
				"dropped without a word when the topics are applied", k)
		}
		if seen[k] {
			t.Errorf("keyword %q is listed twice", k)
		}
		seen[k] = true
	}
}
