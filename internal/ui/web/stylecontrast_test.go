package web

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/ui/theme"
)

var (
	cssComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	cssBlock   = regexp.MustCompile(`([^{}]+)\{([^{}]*)\}`)
	colorMix   = regexp.MustCompile(`^color-mix\(in srgb, var\((--[a-z0-9-]+)\) (\d+)%, var\((--[a-z0-9-]+)\)\)$`)
)

// declared returns the last value a rule naming selector gives prop, or "".
func declared(css, selector, prop string) string {
	decl := regexp.MustCompile(`(?:^|;)\s*` + prop + `\s*:\s*([^;]+)`)
	var out string
	for _, m := range cssBlock.FindAllStringSubmatch(css, -1) {
		// A plain split would cut the list inside :is(.a, .b).
		if !strings.Contains(", "+strings.Join(strings.Fields(m[1]), " ")+",", ", "+selector+",") {
			continue
		}
		if d := decl.FindStringSubmatch(m[2]); d != nil {
			out = strings.TrimSpace(d[1])
		}
	}
	return out
}

func rgbOf(t *testing.T, value string, vars map[string]string) [3]float64 {
	t.Helper()
	if m := colorMix.FindStringSubmatch(value); m != nil {
		a, b := rgbOf(t, "var("+m[1]+")", vars), rgbOf(t, "var("+m[3]+")", vars)
		p, _ := strconv.ParseFloat(m[2], 64)
		for i := range a {
			a[i] = a[i]*p/100 + b[i]*(1-p/100)
		}
		return a
	}
	hex, ok := vars[strings.TrimSuffix(strings.TrimPrefix(value, "var("), ")")]
	if !ok {
		t.Fatalf("cannot resolve the color %q", value)
	}
	var out [3]float64
	for i := range out {
		v, err := strconv.ParseUint(hex[1+2*i:3+2*i], 16, 8)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = float64(v)
	}
	return out
}

func ratio(a, b [3]float64) float64 {
	lum := func(c [3]float64) float64 {
		var sum float64
		for i, weight := range []float64{0.2126, 0.7152, 0.0722} {
			v := c[i] / 255
			if v <= 0.04045 {
				v /= 12.92
			} else {
				v = math.Pow((v+0.055)/1.055, 2.4)
			}
			sum += weight * v
		}
		return sum
	}
	x, y := lum(a), lum(b)
	return (math.Max(x, y) + 0.05) / (math.Min(x, y) + 0.05)
}

// theme's own floor covers Ink and Ink2. These are the dashboard rules that set
// small colored text on another ground.
func TestDashboardTextClearsItsGroundInEveryTheme(t *testing.T) {
	css := cssComment.ReplaceAllString(readAsset(t, "app.css"), "")
	// ground is the background a selector declares, or under when it has none.
	ground := func(selector, under string) string {
		if v := declared(css, selector, "background"); v != "" {
			return v
		}
		return under
	}
	rail := ".rail .dom:is(:hover, .on):not(.partial) .s:is(.b-crit, .b-high)"

	cases := []struct {
		name, fg, bg string
		floor        float64
	}{
		{"High filter chip", "var(--crit)", ground(".chip.c-high", "var(--ink)"), 4.5},
		{"High overview chip", "var(--crit)", ground(".over-chip.sev-high", "var(--ink)"), 4.5},
		{"High on the selected row", "var(--crit)", ground(".finding.active", "var(--ink)"), 4.5},
		{"service on the selected row", "var(--slate)", ground(".finding.active", "var(--ink)"), 4.5},
		{"skipped domain in the coverage notice", "var(--slate)", ground(".domains", "var(--ink)"), 4.5},
		{"failed domain in the coverage notice", "var(--crit)", ground(".domains", "var(--ink)"), 4.5},
		{"Low filter chip under the pointer", "var(--low)", ground(".chip.c-low:hover", ground(".chip:hover", "var(--ink)")), 3.5},
		{"red score on a raised rail row", strings.ReplaceAll(declared(css, rail, "color"), "--c)", "--crit)"), ground(".rail .dom.on", "var(--ink-2)"), 4.5},
		{"orange score on a raised rail row", strings.ReplaceAll(declared(css, rail, "color"), "--c)", "--high)"), ground(".rail .dom.on", "var(--ink-2)"), 4.5},
	}
	for _, c := range cases {
		// The chips name their severity color --sev.
		bg := strings.ReplaceAll(c.bg, "--sev)", "--crit)")
		fg := c.fg
		if fg == "" {
			fg = "var(--crit)" // no override: the band color is used as is
		}
		for _, th := range theme.All() {
			p := th.Palette
			vars := map[string]string{
				"--ink": p.Ink, "--ink-2": p.Ink2, "--ink-3": p.Ink3, "--line-2": p.Line2,
				"--bone": p.Bone, "--slate": p.Slate, "--crit": p.Crit, "--high": p.High,
				"--med": p.Med, "--low": p.Low,
			}
			if got := ratio(rgbOf(t, fg, vars), rgbOf(t, bg, vars)); got < c.floor {
				t.Errorf("%s: %s is %.2f:1, want at least %.1f:1", th.ID, c.name, got, c.floor)
			}
		}
	}
}

// The rail is hidden on a phone, so the axes strip is the only place a domain's
// score after the safe fixes can appear there.
func TestEveryWidthShowsADomainsHeadroom(t *testing.T) {
	css := cssComment.ReplaceAllString(readAsset(t, "app.css"), "")
	if got := declared(css, ".axis-after", "display"); got == "none" {
		t.Error("app.css hides .axis-after, so a narrow screen shows no per-domain headroom")
	}
}
