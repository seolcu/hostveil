package docs

import (
	"image/png"
	"math"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var cssRuleRe = regexp.MustCompile(`([^{}]+)\{([^{}]*)\}`)

// cssDecl returns the last value a rule naming selector gives prop, or "".
func cssDecl(css, selector, prop string) string {
	decl := regexp.MustCompile(`(?:^|;)\s*` + regexp.QuoteMeta(prop) + `\s*:\s*([^;]+)`)
	var out string
	for _, m := range cssRuleRe.FindAllStringSubmatch(css, -1) {
		for _, sel := range strings.Split(m[1], ",") {
			if strings.Join(strings.Fields(sel), " ") != selector {
				continue
			}
			if d := decl.FindStringSubmatch(m[2]); d != nil {
				out = strings.TrimSpace(d[1])
			}
		}
	}
	return out
}

func luminance(t *testing.T, hex string, scale float64) float64 {
	t.Helper()
	var sum float64
	for i, weight := range []float64{0.2126, 0.7152, 0.0722} {
		v, err := strconv.ParseUint(hex[1+2*i:3+2*i], 16, 8)
		if err != nil {
			t.Fatalf("%q is not a #rrggbb color: %v", hex, err)
		}
		c := math.Min(1, float64(v)/255*scale)
		if c <= 0.04045 {
			c /= 12.92
		} else {
			c = math.Pow((c+0.055)/1.055, 2.4)
		}
		sum += weight * c
	}
	return sum
}

// siteContrast is the WCAG ratio of two colors under a brightness() filter.
func siteContrast(t *testing.T, fg, bg string, brightness float64) float64 {
	t.Helper()
	a, b := luminance(t, fg, brightness), luminance(t, bg, brightness)
	return (math.Max(a, b) + 0.05) / (math.Min(a, b) + 0.05)
}

// siteColors reads the custom properties of the light and dark schemes.
func siteColors(t *testing.T, css string) map[string]map[string]string {
	t.Helper()
	dark := strings.Index(css, "prefers-color-scheme: dark")
	if dark < 0 {
		t.Fatal("styles.css has no dark scheme")
	}
	read := func(part string, into map[string]string) {
		for _, m := range regexp.MustCompile(`(--[a-z-]+):\s*(#[0-9a-f]{6})`).FindAllStringSubmatch(part, -1) {
			into[m[1]] = m[2]
		}
	}
	end := dark + strings.Index(css[dark:], "\n}")
	light, night := map[string]string{}, map[string]string{}
	read(css[:dark], light)
	read(css[:dark], night)
	read(css[dark:end], night)
	return map[string]map[string]string{"light": light, "dark": night}
}

func cssVar(t *testing.T, colors map[string]string, value string) string {
	t.Helper()
	hex, ok := colors[strings.TrimSuffix(strings.TrimPrefix(value, "var("), ")")]
	if !ok {
		t.Fatalf("cannot resolve the color %q", value)
	}
	return hex
}

// The figure captions sit on a dark ground in both schemes, and .docs-prose
// strong would otherwise color their label with the page's Text.
func TestDocsCaptionLabelIsReadable(t *testing.T) {
	styles := stripCSSComments(readRepoFile(t, filepath.Join("site", "styles.css")))
	docs := stripCSSComments(readRepoFile(t, filepath.Join("site", "docs.css")))
	for scheme, colors := range siteColors(t, styles) {
		fg := cssVar(t, colors, cssDecl(docs, ".docs-prose figcaption strong", "color"))
		bg := cssVar(t, colors, cssDecl(styles, "figcaption", "background"))
		if got := siteContrast(t, fg, bg, 1); got < 4.5 {
			t.Errorf("%s: docs caption label %s on %s is %.2f:1, want at least 4.5:1", scheme, fg, bg, got)
		}
	}
}

func TestPrimaryButtonStaysReadableOnHover(t *testing.T) {
	styles := stripCSSComments(readRepoFile(t, filepath.Join("site", "styles.css")))
	for scheme, colors := range siteColors(t, styles) {
		for _, state := range []string{".button.primary:hover", ".button.primary:focus-visible"} {
			bg := cssDecl(styles, state, "background")
			if bg == "" {
				bg = cssDecl(styles, ".button.primary", "background")
			}
			scale := 1.0
			if f := cssDecl(styles, state, "filter"); f != "" {
				var err error
				scale, err = strconv.ParseFloat(strings.TrimSuffix(strings.TrimPrefix(f, "brightness("), ")"), 64)
				if err != nil {
					t.Fatalf("%s: unexpected filter %q", state, f)
				}
			}
			fg := cssVar(t, colors, cssDecl(styles, ".button.primary", "color"))
			if got := siteContrast(t, fg, cssVar(t, colors, bg), scale); got < 4.5 {
				t.Errorf("%s %s: button text is %.2f:1, want at least 4.5:1", scheme, state, got)
			}
		}
	}
}

func TestScreenshotCardsHoldStillUnderReducedMotion(t *testing.T) {
	styles := stripCSSComments(readRepoFile(t, filepath.Join("site", "styles.css")))
	start := strings.Index(styles, "@media (prefers-reduced-motion: reduce)")
	if start < 0 {
		t.Fatal("styles.css has no reduced-motion block")
	}
	reduced := styles[strings.Index(styles[start:], "{")+start+1:]
	for _, sel := range []string{".screenshot-card:hover", ".screenshot-card:focus-visible"} {
		if got := cssDecl(reduced, sel, "transform"); got != "none" {
			t.Errorf("%s moves under reduced motion (transform %q)", sel, got)
		}
	}
}

// A file path or test name in inline code is one word, and without wrapping it
// makes a phone page scroll sideways. This checks the rule; layout needs a
// browser.
func TestDocsProseBreaksLongWords(t *testing.T) {
	docs := stripCSSComments(readRepoFile(t, filepath.Join("site", "docs.css")))
	if got := cssDecl(docs, ".docs-prose", "overflow-wrap"); got != "break-word" && got != "anywhere" {
		t.Errorf(".docs-prose has overflow-wrap %q, so a long word widens the page", got)
	}
}

// The declared size reserves the box of a lazy image, so a different shape
// moves the page when it loads.
func TestDashboardScreenshotSizeMatchesThePages(t *testing.T) {
	cfg, err := png.DecodeConfig(strings.NewReader(readRepoFile(t, filepath.Join("site", "assets", "web.png"))))
	if err != nil {
		t.Fatal(err)
	}
	tag := regexp.MustCompile(`web\.png"[^>]*width="(\d+)" height="(\d+)"`)
	for _, page := range []string{"index.html", "docs/interfaces.html", "ko/index.html", "ko/docs/interfaces.html"} {
		m := tag.FindStringSubmatch(readRepoFile(t, filepath.Join("site", filepath.FromSlash(page))))
		if m == nil {
			t.Fatalf("site/%s declares no size for web.png", page)
		}
		w, _ := strconv.Atoi(m[1])
		h, _ := strconv.Atoi(m[2])
		if w*cfg.Height != h*cfg.Width {
			t.Errorf("site/%s declares web.png as %dx%d and the file is %dx%d", page, w, h, cfg.Width, cfg.Height)
		}
	}
}
