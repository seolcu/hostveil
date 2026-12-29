package docs

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// siteFiles calls fn with every file under site/ that has one of the extensions.
func siteFiles(t *testing.T, fn func(rel, text string), exts ...string) {
	t.Helper()
	root := repoRoot(t)
	var seen int
	err := filepath.WalkDir(filepath.Join(root, "site"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		for _, ext := range exts {
			if filepath.Ext(path) != ext {
				continue
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			seen++
			fn(filepath.ToSlash(rel), string(raw))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen == 0 {
		t.Fatalf("found no %v files under site/; the walk is broken", exts)
	}
}

var (
	htmlComment = regexp.MustCompile(`(?s)<!--.*?-->`)
	htmlTag     = regexp.MustCompile(`(?s)<([a-zA-Z][a-zA-Z0-9-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>`)
	htmlAttr    = regexp.MustCompile(`(?s)([a-zA-Z:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
	styleBlock  = regexp.MustCompile(`(?is)<style\b[^>]*>(.*?)</style>`)
	scriptBlock = regexp.MustCompile(`(?is)<script\b[^>]*>(.*?)</script>`)

	externalURL = regexp.MustCompile(`(?i)^\s*(?:https?:)?//`)
	// Whitespace or a comma comes before each later candidate of a srcset.
	externalInSrcset = regexp.MustCompile(`(?i)(?:^|[\s,])(?:https?:)?//`)
	externalInCSS    = regexp.MustCompile(`(?i)(?:url\(\s*|@import\s*)["']?\s*(?:https?:)?//[^"')\s;]*`)
	imageSetOpen     = regexp.MustCompile(`(?i)image-set\(`)
	cssURLFunc       = regexp.MustCompile(`(?i)url\(\s*(?:"[^"]*"|'[^']*'|[^)"']*)\s*\)`)
	externalInQuotes = regexp.MustCompile(`(?i)["']\s*(?:https?:)?//[^"']*`)
	quotedURLInJS    = regexp.MustCompile("(?i)[\"'`](?:https?:)?//[^\"'`\\s]+")
)

// A link with one of these rels names a page and loads nothing.
var linkLoadsNothing = map[string]bool{"canonical": true, "alternate": true}

// imageSets lists each image-set() in a stylesheet up to its matching parenthesis,
// however deep the functions inside it nest. A parenthesis in a string or after a
// backslash is text. One that never closes ends at the first ";" or "}" outside
// the functions in it, or at the end of the input, where CSS closes it.
func imageSets(css string) []string {
	var out []string
	for {
		open := imageSetOpen.FindStringIndex(css)
		if open == nil {
			return out
		}
		end, depth, quote, stop := open[1], 1, byte(0), 0
		for ; end < len(css) && depth > 0; end++ {
			switch c := css[end]; {
			case c == '\\':
				end++
			case quote != 0:
				if c == quote {
					quote = 0
				}
			case c == '"' || c == '\'':
				quote = c
			case c == '(':
				depth++
			case c == ')':
				depth--
			case (c == ';' || c == '}') && depth == 1 && stop == 0:
				stop = end
			}
		}
		if depth > 0 && stop > 0 {
			end = stop
		}
		end = min(end, len(css))
		out = append(out, css[open[0]:end])
		css = css[end:]
	}
}

// cssRequests lists the URLs on other hosts that a stylesheet would fetch.
func cssRequests(css string) []string {
	out := externalInCSS.FindAllString(css, -1)
	for _, set := range imageSets(css) {
		// image-set() also takes a bare string as a URL. url() is already counted
		// above.
		out = append(out, externalInQuotes.FindAllString(cssURLFunc.ReplaceAllString(set, ""), -1)...)
	}
	return out
}

// externalRequests lists what a browser would fetch from another host while it
// loads the page. A link the reader has to click is not one.
func externalRequests(page string) []string {
	page = htmlComment.ReplaceAllString(page, "")
	var out []string
	for _, m := range styleBlock.FindAllStringSubmatch(page, -1) {
		out = append(out, cssRequests(stripCSSComments(m[1]))...)
	}
	for _, m := range scriptBlock.FindAllStringSubmatch(page, -1) {
		out = append(out, quotedURLInJS.FindAllString(m[1], -1)...)
	}
	page = scriptBlock.ReplaceAllStringFunc(page, func(s string) string { return s[:strings.Index(s, ">")+1] })
	for _, m := range htmlTag.FindAllStringSubmatch(page, -1) {
		tag := strings.ToLower(m[1])
		attrs := map[string]string{}
		for _, a := range htmlAttr.FindAllStringSubmatch(m[2], -1) {
			attrs[strings.ToLower(a[1])] = a[2] + a[3] + a[4]
		}
		for name, value := range attrs {
			var external bool
			switch name {
			case "src", "poster", "data":
				external = externalURL.MatchString(value)
			case "srcset", "imagesrcset":
				external = externalInSrcset.MatchString(value)
			case "style":
				external = len(cssRequests(value)) > 0
			case "href", "xlink:href":
				switch tag {
				case "link":
					external = externalURL.MatchString(value) && !linkLoadsNothing[strings.ToLower(attrs["rel"])]
				case "base", "image", "use":
					external = externalURL.MatchString(value)
				}
			}
			if external {
				out = append(out, "<"+tag+" "+name+"="+value+">")
			}
		}
	}
	return out
}

// A request to another host gives it the visitor's IP address, so a page loads
// everything from the site itself.
func TestTheSiteRequestsNothingFromAnotherHost(t *testing.T) {
	siteFiles(t, func(rel, text string) {
		for _, r := range externalRequests(text) {
			t.Errorf("%s loads from another host: %s", rel, r)
		}
	}, ".html", ".svg")
	siteFiles(t, func(rel, text string) {
		for _, r := range cssRequests(stripCSSComments(text)) {
			t.Errorf("%s loads from another host: %s", rel, r)
		}
	}, ".css")
	siteFiles(t, func(rel, text string) {
		for _, r := range quotedURLInJS.FindAllString(text, -1) {
			t.Errorf("%s names a URL on another host: %s", rel, r)
		}
	}, ".js")
}

func TestExternalRequestsAreRecognized(t *testing.T) {
	for _, page := range []string{
		`<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>`,
		`<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">`,
		`<link href='//fonts.googleapis.com/css2' rel=stylesheet>`,
		`<link rel="preload" as="font" href="https://example.com/a.woff2">`,
		`<script src="https://example.com/a.js" defer></script>`,
		`<script>fetch("https://example.com/a")</script>`,
		`<img srcset="a.png 1x, https://example.com/b.png 2x">`,
		`<style>@import "https://example.com/a.css";</style>`,
		`<style>@font-face { src: url(//example.com/a.woff2) }</style>`,
		`<p style="background: url('https://example.com/a.png')">`,
	} {
		if len(externalRequests(page)) != 1 {
			t.Errorf("want one external request in %s, got %q", page, externalRequests(page))
		}
	}
	for _, page := range []string{
		`<link rel="canonical" href="https://hostveil.seolcu.com/">`,
		`<meta property="og:image" content="https://hostveil.seolcu.com/a.png">`,
		`<a href="https://github.com/seolcu/hostveil">GitHub</a>`,
		`<link rel="stylesheet" href="../styles.css">`,
		`<code>url(https://example.com)</code>`,
		`<!-- <img src="https://example.com/a.png"> -->`,
	} {
		if got := externalRequests(page); len(got) != 0 {
			t.Errorf("%s loads nothing external, got %q", page, got)
		}
	}
}

// Forms that carry a URL without the usual url( or attribute spelling.
func TestExternalRequestsInLessCommonFormsAreRecognized(t *testing.T) {
	for _, page := range []string{
		`<style>@import"https://example.com/a.css";</style>`,
		`<style>@import'//example.com/a.css';</style>`,
		`<style>a { background: image-set("https://example.com/a.png" 1x) }</style>`,
		`<style>a { background: -webkit-image-set(url(a.png) 1x, '//example.com/b.png' 2x) }</style>`,
		`<style>a { background: image-set("a.avif" type("image/avif"), "https://example.com/a.png") }</style>`,
		`<style>a { background: image-set(url("https://example.com/a.png") 1x) }</style>`,
		`<style>a { background: image-set(linear-gradient(rgb(0,0,0),red) 1x, "https://example.com/a.png" 2x) }</style>`,
		`<style>a { background: image-set(linear-gradient(rgb(calc(1*(2 + 3)),0,0),red) 1x, "https://example.com/a.png" 2x) }</style>`,
		`<p style="background: image-set('https://example.com/a.png' 1x)">`,
		`<base href="https://example.com/">`,
		`<base href=//example.com/>`,
		`<style>a { background: image-set("a).png" 1x, "https://example.com/a.png" 2x) }</style>`,
		`<style>a { background: image-set("a.png" 1x) } b { background: image-set("https://example.com/b.png" 1x) }</style>`,
		`<p style="background: image-set('https://example.com/a.png' 1x">`,
	} {
		if got := externalRequests(page); len(got) != 1 {
			t.Errorf("want one external request in %s, got %q", page, got)
		}
	}
	for _, page := range []string{
		`<style>@import"a.css";</style>`,
		`<style>a { background: image-set("a.png" 1x, "b.png" 2x) }</style>`,
		`<style>a { background: image-set("a.png" 1x) } b::after { content: "https://example.com" }</style>`,
		`<style>a { background: image-set(linear-gradient(rgb(0,0,0),red) 1x, "a).png" 2x) } b::after { content: "https://example.com" }</style>`,
		`<style>a { background: image-set("a(.png" 1x) } b::after { content: "https://example.com" }</style>`,
		`<style>a { background: image-set("a\"(.png" 1x) } b::after { content: "https://example.com" }</style>`,
		`<style>a { background: image-set("a.png" 1x; } b::after { content: "https://example.com" }</style>`,
		`<base href="/docs/">`,
		`<base target="_blank"><a href="https://github.com/seolcu/hostveil">GitHub</a>`,
	} {
		if got := externalRequests(page); len(got) != 0 {
			t.Errorf("%s loads nothing external, got %q", page, got)
		}
	}
}

type fontFace struct{ family, src, weight, unicodeRange string }

func siteFontFaces(t *testing.T) []fontFace {
	t.Helper()
	var faces []fontFace
	for _, file := range []string{"styles.css", "korean.css"} {
		for _, m := range cssRuleRe.FindAllStringSubmatch(stripCSSComments(readRepoFile(t, filepath.Join("site", file))), -1) {
			if strings.TrimSpace(m[1]) != "@font-face" {
				continue
			}
			decl := map[string]string{}
			for _, d := range strings.Split(m[2], ";") {
				if k, v, ok := strings.Cut(d, ":"); ok {
					decl[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
			}
			faces = append(faces, fontFace{strings.Trim(decl["font-family"], `"`), decl["src"], decl["font-weight"], decl["unicode-range"]})
		}
	}
	return faces
}

var fontFileRe = regexp.MustCompile(`url\(assets/fonts/([^)]+)\)`)

// Every font in site/assets/fonts is used, recorded with its origin and version,
// and shipped with its license.
func TestEveryWebfontHasItsSourceAndLicense(t *testing.T) {
	dir := filepath.Join(repoRoot(t), "site", "assets", "fonts")
	recorded := map[string]bool{}
	for _, f := range readKoreanManifest(t).fonts {
		recorded[f.name] = true
	}
	row := regexp.MustCompile(`(?m)^font (\S+) version:[\d.]+ sha256:([0-9a-f]{64}) license:(\S+)\n  https://\S+$`)
	for _, m := range row.FindAllStringSubmatch(readRepoFile(t, "site/assets/fonts/sources.txt"), -1) {
		recorded[m[1]] = true
		raw, err := os.ReadFile(filepath.Join(dir, m[1]))
		if err != nil {
			t.Errorf("sources.txt names %s: %v", m[1], err)
			continue
		}
		if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != m[2] {
			t.Errorf("%s is not the file sources.txt records", m[1])
		}
		if !strings.Contains(readRepoFile(t, "site/assets/fonts/"+m[3]), "SIL OPEN FONT LICENSE Version 1.1") {
			t.Errorf("%s does not contain the license of %s", m[3], m[1])
		}
	}

	used := map[string]bool{}
	for _, f := range siteFontFaces(t) {
		for _, m := range fontFileRe.FindAllStringSubmatch(f.src, -1) {
			used[m[1]] = true
			if !recorded[m[1]] {
				t.Errorf("%s has no source on record", m[1])
			}
		}
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.woff2"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no fonts in %s (%v)", dir, err)
	}
	for _, f := range files {
		if !used[filepath.Base(f)] {
			t.Errorf("no stylesheet uses %s", filepath.Base(f))
		}
	}
}

// The families and weights the design uses. A missing weight is drawn from the
// nearest one, which no other check reports.
func TestWebfontsKeepTheirWeights(t *testing.T) {
	want := map[string]string{
		"IBMPlexSans-latin.woff2":   "400 600",
		"IBMPlexSans-greek.woff2":   "400 600",
		"JetBrainsMono-latin.woff2": "400 600",
		"JetBrainsMono-greek.woff2": "400 600",
		"SpaceGrotesk-latin.woff2":  "500 700",
		"NotoSansKR-400.woff2":      "400",
		"NotoSansKR-700.woff2":      "700",
	}
	got := map[string]string{}
	for _, f := range siteFontFaces(t) {
		if m := fontFileRe.FindStringSubmatch(f.src); m != nil {
			got[m[1]] = f.weight
		}
	}
	for file, weight := range want {
		if got[file] != weight {
			t.Errorf("%s is declared with weight %q, want %q", file, got[file], weight)
		}
	}
}

// Only the Latin and Greek subsets are shipped. A letter outside them would be
// drawn by a system font in the middle of a word.
func TestEveryLetterOnTheSiteIsInAWebfontRange(t *testing.T) {
	var ranges [][2]rune
	for _, f := range siteFontFaces(t) {
		if !fontFileRe.MatchString(f.src) {
			continue
		}
		for _, r := range strings.Split(f.unicodeRange, ",") {
			lo, hi, isRange := strings.Cut(strings.TrimPrefix(strings.TrimSpace(r), "U+"), "-")
			if !isRange {
				hi = lo
			}
			a, errA := strconv.ParseInt(lo, 16, 32)
			b, errB := strconv.ParseInt(hi, 16, 32)
			if errA != nil || errB != nil {
				t.Fatalf("cannot read the unicode-range %q of %s", r, f.src)
			}
			ranges = append(ranges, [2]rune{rune(a), rune(b)})
		}
	}
	covered := func(r rune) bool {
		for _, b := range ranges {
			if r >= b[0] && r <= b[1] {
				return true
			}
		}
		return false
	}
	siteFiles(t, func(rel, text string) {
		reported := map[rune]bool{}
		for _, r := range text {
			if unicode.IsLetter(r) && !covered(r) && !reported[r] {
				reported[r] = true
				t.Errorf("%s has %q (U+%04X), which no webfont range covers; add the subset from Google Fonts to site/assets/fonts and styles.css", rel, r, r)
			}
		}
	}, ".html")
}

// The scaled Arial keeps line lengths close to the webfont, so text does not
// move when the webfont arrives.
func TestWebfontsHaveAScaledFallback(t *testing.T) {
	scaled := map[string]bool{}
	for _, m := range cssRuleRe.FindAllStringSubmatch(stripCSSComments(readRepoFile(t, "site/styles.css")), -1) {
		if strings.Contains(m[2], "local(") && strings.Contains(m[2], "size-adjust:") {
			scaled[cssFontFamily(m[2])] = true
		}
	}
	for _, file := range []string{"styles.css", "korean.css"} {
		css := stripCSSComments(readRepoFile(t, filepath.Join("site", file)))
		for prop, family := range map[string]string{"--font-body": "IBM Plex Sans", "--font-display": "Space Grotesk"} {
			fallback := family + " Fallback"
			if !scaled[fallback] {
				t.Errorf("styles.css declares no scaled face named %q", fallback)
			}
			if stack := cssDecl(css, ":root", prop); !strings.Contains(stack, `"`+family+`", "`+fallback+`"`) {
				t.Errorf("site/%s: %s does not put %q right after %q: %s", file, prop, fallback, family, stack)
			}
		}
	}
}

func cssFontFamily(rule string) string {
	m := regexp.MustCompile(`font-family:\s*"([^"]+)"`).FindStringSubmatch(rule)
	if m == nil {
		return ""
	}
	return m[1]
}
