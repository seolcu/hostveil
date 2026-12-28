package docs

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The Korean webfonts carry only the syllables the site used when
// scripts/korean-subset.py built them. A new syllable falls back to a system font
// in the middle of a word, which no build step reports. The script writes down
// what it built, and these tests read it.

const koreanManifestPath = "site/assets/fonts/coverage.txt"

type koreanFont struct {
	name   string
	size   int64
	sha256 string
}

type koreanManifest struct {
	syllables map[rune]bool
	fonts     []koreanFont
}

// readKoreanManifest parses the manifest: `font` lines name what was built, and
// everything after the `codepoints N` line is the repertoire.
func readKoreanManifest(t *testing.T) koreanManifest {
	t.Helper()
	path := filepath.Join(repoRoot(t), koreanManifestPath)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: %v\n"+
			"  This is written by scripts/korean-subset.py alongside the woff2 files.\n"+
			"  Without it nothing can tell whether the Korean pages have a glyph for\n"+
			"  every syllable they use.", koreanManifestPath, err)
	}

	m := koreanManifest{syllables: map[rune]bool{}}
	var declared int
	var inRepertoire bool
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		if inRepertoire {
			for _, r := range line {
				m.syllables[r] = true
			}
			continue
		}
		fields := strings.Fields(line)
		switch fields[0] {
		case "font":
			if len(fields) != 4 {
				t.Fatalf("%s: malformed font line %q", koreanManifestPath, line)
			}
			size, err := strconv.ParseInt(fields[2], 10, 64)
			if err != nil {
				t.Fatalf("%s: %q has an unparseable size: %v", koreanManifestPath, line, err)
			}
			m.fonts = append(m.fonts, koreanFont{
				name:   fields[1],
				size:   size,
				sha256: strings.TrimPrefix(fields[3], "sha256:"),
			})
		case "codepoints":
			if declared, err = strconv.Atoi(fields[1]); err != nil {
				t.Fatalf("%s: %q has an unparseable count: %v", koreanManifestPath, line, err)
			}
			inRepertoire = true
		}
	}

	if declared == 0 || len(m.syllables) != declared {
		t.Fatalf("%s says it covers %d codepoints and lists %d.\n"+
			"  A manifest that does not agree with itself was edited by hand; re-run\n"+
			"  scripts/korean-subset.py.", koreanManifestPath, declared, len(m.syllables))
	}
	if len(m.fonts) == 0 {
		t.Fatalf("%s names no font files, so this test would pass against no fonts at all", koreanManifestPath)
	}
	return m
}

// hangulBlocks are the ranges site/korean.css declares as its unicode-range.
var hangulBlocks = [][2]rune{
	{0x1100, 0x11FF}, // Hangul Jamo
	{0x3130, 0x318F}, // Hangul Compatibility Jamo
	{0xA960, 0xA97F}, // Hangul Jamo Extended-A
	{0xAC00, 0xD7A3}, // Hangul Syllables
	{0xD7B0, 0xD7FF}, // Hangul Jamo Extended-B
}

func isHangul(r rune) bool {
	for _, b := range hangulBlocks {
		if r >= b[0] && r <= b[1] {
			return true
		}
	}
	return false
}

func koreanPages(t *testing.T) []string {
	t.Helper()
	root := filepath.Join(repoRoot(t), "site", "ko")
	var pages []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(path, ".html") {
			pages = append(pages, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) < 10 {
		t.Fatalf("found %d Korean pages under site/ko; the walk is broken, and a broken "+
			"walk makes every test below pass vacuously", len(pages))
	}
	return pages
}

func TestEveryKoreanSyllableOnTheSiteHasAGlyph(t *testing.T) {
	m := readKoreanManifest(t)

	// The whole file, attributes included: an aria-label or a title attribute
	// needs a glyph too.
	missing := map[rune][]string{}
	for _, page := range koreanPages(t) {
		raw, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(repoRoot(t), page)
		for _, r := range string(raw) {
			if !isHangul(r) || m.syllables[r] {
				continue
			}
			if !slices.Contains(missing[r], rel) {
				missing[r] = append(missing[r], rel)
			}
		}
	}

	if len(missing) == 0 {
		return
	}
	runes := slices.Sorted(maps.Keys(missing))

	var b strings.Builder
	for _, r := range runes {
		fmt.Fprintf(&b, "\n    %q (U+%04X) in %s", r, r, strings.Join(missing[r], ", "))
	}
	t.Errorf("%d Hangul codepoint(s) on the Korean site have no glyph in the shipped subset:%s\n\n"+
		"  Each of these renders in the reader's system font, alone, in the middle of a\n"+
		"  word; a fallback face at an unchosen size, with correct characters on\n"+
		"  either side of it.\n\n"+
		"  Rebuild the fonts:  pip install fonttools brotli && python3 scripts/korean-subset.py\n"+
		"  and commit site/assets/fonts/ along with the Korean copy that needed them.",
		len(missing), b.String())
}

func TestTheKoreanFontsAreTheOnesTheManifestDescribes(t *testing.T) {
	m := readKoreanManifest(t)
	dir := filepath.Join(repoRoot(t), "site", "assets", "fonts")

	for _, f := range m.fonts {
		blob, err := os.ReadFile(filepath.Join(dir, f.name))
		if err != nil {
			t.Errorf("%s is named by %s but is not there: %v", f.name, koreanManifestPath, err)
			continue
		}
		sum := sha256.Sum256(blob)
		if got := hex.EncodeToString(sum[:]); got != f.sha256 {
			t.Errorf("site/assets/fonts/%s does not hash to what %s recorded.\n"+
				"    manifest sha256 %s (%d bytes)\n"+
				"    file     sha256 %s (%d bytes)\n"+
				"  The font and the record of what it covers came from different runs, so the\n"+
				"  coverage test above is checking the wrong thing. Re-run scripts/korean-subset.py.",
				f.name, koreanManifestPath, f.sha256, f.size, got, len(blob))
		}
	}

	css := readRepoFile(t, filepath.Join("site", "korean.css"))
	for _, ref := range regexp.MustCompile(`url\(assets/fonts/([^)]+)\)`).FindAllStringSubmatch(css, -1) {
		known := slices.ContainsFunc(m.fonts, func(f koreanFont) bool { return f.name == ref[1] })
		if !known {
			t.Errorf("site/korean.css loads assets/fonts/%s, which %s does not describe",
				ref[1], koreanManifestPath)
		}
	}
}

// A brace or a selector inside a comment is not part of a rule.
var cssComment = regexp.MustCompile(`(?s)/\*.*?\*/`)

func stripCSSComments(s string) string { return cssComment.ReplaceAllString(s, "") }

// trackedSelector is one selector that opens a rule setting letter-spacing.
type trackedSelector struct {
	file     string
	selector string
	value    float64
}

// wideTrackedSelectors finds every selector in a stylesheet whose rule sets a
// letter-spacing above min. The walk back from the declaration stops at the
// nearest brace of either kind, so a media query is not read as part of a
// selector.
func wideTrackedSelectors(t *testing.T, file string, min float64) []trackedSelector {
	t.Helper()
	css := stripCSSComments(readRepoFile(t, filepath.Join("site", file)))
	decl := regexp.MustCompile(`letter-spacing:\s*([0-9.]+)em`)

	var found []trackedSelector
	for _, loc := range decl.FindAllStringSubmatchIndex(css, -1) {
		value, err := strconv.ParseFloat(css[loc[2]:loc[3]], 64)
		if err != nil || value <= min {
			continue
		}
		open := strings.LastIndex(css[:loc[0]], "{")
		if open < 0 {
			continue
		}
		start := strings.LastIndexAny(css[:open], "{}") + 1
		for _, sel := range strings.Split(css[start:open], ",") {
			if sel = strings.Join(strings.Fields(sel), " "); sel != "" {
				found = append(found, trackedSelector{file: file, selector: sel, value: value})
			}
		}
	}
	return found
}

// Latin micro-labels are letterspaced because capitals set tight without it.
// Hangul carries its own sidebearings, and the same value breaks a label into
// loose syllables. site/korean.css resets them, and this checks that its selector
// list is complete.
func TestKoreanTypographyRetracksEveryWideLabel(t *testing.T) {
	const threshold = 0.05

	exempt := map[string]string{
		".hero-panel::before": "its content is a CSS string, Latin in both languages",
	}

	korean := stripCSSComments(readRepoFile(t, filepath.Join("site", "korean.css")))
	var wide []trackedSelector
	wide = append(wide, wideTrackedSelectors(t, "styles.css", threshold)...)
	wide = append(wide, wideTrackedSelectors(t, "docs.css", threshold)...)
	if len(wide) < 5 {
		t.Fatalf("harvested only %d wide-tracked selectors from the stylesheets; the parse "+
			"is broken, and a broken parse makes this test pass on anything", len(wide))
	}

	for _, w := range wide {
		if _, ok := exempt[w.selector]; ok {
			continue
		}
		if strings.Contains(korean, w.selector) {
			continue
		}
		t.Errorf("site/%s tracks %s at %gem, and site/korean.css does not retrack it.\n"+
			"  At that width Hangul sets as separated syllables. Add\n"+
			"  the selector to the --track-ko-label rule in site/korean.css, or exempt it\n"+
			"  here with the reason its text is never Korean.", w.file, w.selector, w.value)
	}
}

// The English pages have three Hangul syllables, in the language switcher.
// Linking korean.css there would make every English reader fetch a Korean serif
// for them.
func TestOnlyTheKoreanPagesLinkTheKoreanStylesheet(t *testing.T) {
	root := filepath.Join(repoRoot(t), "site")
	koDir := filepath.Join(root, "ko") + string(filepath.Separator)

	var seen int
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".html") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		seen++
		rel, _ := filepath.Rel(repoRoot(t), path)
		links := strings.Contains(string(raw), "korean.css")
		switch korean := strings.HasPrefix(path, koDir); {
		case korean && !links:
			t.Errorf("%s is a Korean page and does not link korean.css, so its Hangul is "+
				"drawn by whatever the reader's system falls back to", rel)
		case !korean && links:
			t.Errorf("%s is an English page and links korean.css, which makes every English "+
				"reader fetch a Korean serif for the three syllables in the 한국어 switcher", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 20 {
		t.Fatalf("walked only %d pages under site/; the walk is broken", seen)
	}
}

// --font-mono has no Korean face, so Hangul in a label set in it falls to the
// system's fixed-width CJK font. site/korean.css puts the Korean face first on
// those labels.
func TestKoreanMonoLabelsUseTheKoreanFace(t *testing.T) {
	latinOnly := map[string]string{
		"code": "code is meant to stay fixed-width", "pre": "as code", ".terminal-bar": "empty dots",
		".docs-prose code":                  "as code",
		".hero-panel::before":               "a Latin CSS string",
		".finding span":                     "severity names are not translated",
		".finding small":                    "finding IDs",
		".ledger-bar-value":                 "numbers",
		".flow-list span":                   "step numbers",
		".sev":                              "severity names are not translated",
		".fix-kind":                         "remediation names are not translated",
		".fix-actions dt":                   "finding IDs",
		".docs-prose .rm-track .rm-version": "version numbers",
		".docs-prose .changelog-date":       "dates",
		".docs-prose .changelog-entries > li > p:first-child strong:first-child": "English scope names",
	}

	korean := map[string]bool{}
	for _, m := range cssRuleRe.FindAllStringSubmatch(stripCSSComments(readRepoFile(t, filepath.Join("site", "korean.css"))), -1) {
		if strings.Contains(m[2], `font-family: "Noto Sans KR", var(--font-mono)`) {
			for _, sel := range strings.Split(m[1], ",") {
				korean[strings.Join(strings.Fields(sel), " ")] = true
			}
		}
	}

	mono := regexp.MustCompile(`font(-family)?:[^;]*var\(--font-mono\)`)
	var seen int
	for _, file := range []string{"styles.css", "docs.css"} {
		for _, m := range cssRuleRe.FindAllStringSubmatch(stripCSSComments(readRepoFile(t, filepath.Join("site", file))), -1) {
			if !mono.MatchString(m[2]) {
				continue
			}
			for _, sel := range strings.Split(m[1], ",") {
				sel = strings.Join(strings.Fields(sel), " ")
				seen++
				if _, ok := latinOnly[sel]; !ok && !korean[sel] {
					t.Errorf("site/%s sets %s in --font-mono and site/korean.css gives it no Korean face", file, sel)
				}
			}
		}
	}
	if seen < 10 {
		t.Fatalf("found only %d selectors set in --font-mono; the parse is broken", seen)
	}
}
