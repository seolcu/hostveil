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
	// railScore is the color of a raised row's score in one band: the override,
	// or the band's own color when there is none.
	railScore := func(band string) string {
		own := declared(css, ".b-"+band, "--c")
		if own == "" {
			t.Fatalf("app.css gives .b-%s no --c", band)
		}
		if v := declared(css, rail, "color"); v != "" {
			return strings.ReplaceAll(v, "var(--c)", own)
		}
		return own
	}
	// onSelected is the color of one kind of text on the selected row: the
	// override for that row, or the color every row gives it.
	onSelected := func(override, base string) string {
		if v := declared(css, override, "color"); v != "" {
			return v
		}
		if strings.HasPrefix(base, ".") {
			base = declared(css, base, "color")
		}
		return base
	}
	selected := ground(".finding.active", "var(--ink)")

	type textCase struct {
		name, fg, bg string
		floor        float64
	}
	cases := []textCase{
		{"High filter chip", "var(--crit)", ground(".chip.c-high", "var(--ink)"), 4.5},
		{"High overview chip", "var(--crit)", ground(".over-chip.sev-high", "var(--ink)"), 4.5},
		{"title on the selected row", onSelected(".finding.active .title .name", ".finding .title .name"), selected, 4.5},
		{"High on the selected row", onSelected(".finding.active.high .sev", "var(--crit)"), selected, 4.5},
		{"Medium on the selected row", onSelected(".finding.active.medium .sev", "var(--med)"), selected, 4.5},
		{"Low on the selected row", onSelected(".finding.active.low .sev", "var(--low)"), selected, 4.5},
		{"service on the selected row", onSelected(".finding.active .svc", "var(--slate)"), selected, 4.5},
		{"Auto on the selected row", onSelected(".finding.active:not(.pending) .title .rem.rem-auto", ".finding .title .rem.rem-auto"), selected, 4.5},
		{"Review on the selected row", onSelected(".finding.active:not(.pending) .title .rem.rem-review", ".finding .title .rem.rem-review"), selected, 4.5},
		{"Manual on the selected row", onSelected(".finding.active:not(.pending) .title .rem.rem-manual", ".finding .title .rem.rem-manual"), selected, 4.5},
		{"Unavailable on the selected row", onSelected(".finding.active:not(.pending) .title .rem.rem-unavailable", ".finding .title .rem.rem-unavailable"), selected, 4.5},
		{"pending fix on the selected row", onSelected(".finding.active.pending .title .rem", ".finding.pending .title .rem"), selected, 4.5},
		{"skipped domain in the coverage notice", "var(--slate)", ground(".domains", "var(--ink)"), 4.5},
		{"failed domain in the coverage notice", "var(--crit)", ground(".domains", "var(--ink)"), 4.5},
		{"Low filter chip under the pointer", "var(--low)", ground(".chip.c-low:hover", ground(".chip:hover", "var(--ink)")), 3.5},
		{"red score on a raised rail row", railScore("crit"), ground(".rail .dom.on", "var(--ink-2)"), 4.5},
		{"orange score on a raised rail row", railScore("high"), ground(".rail .dom.on", "var(--ink-2)"), 4.5},
	}
	// The pickers' pairs come from their own rules, so a changed declaration is
	// measured. A state without a color of its own keeps the resting one.
	for _, id := range []string{"#lang", "#theme", "#sort"} {
		color := declared(css, id, "color")
		bg := ground(id, "var(--ink-2)")
		cases = append(cases, textCase{id, color, bg, 4.5})
		for _, state := range []string{":hover", ":focus-visible"} {
			stateColor := color
			if v := declared(css, id+state, "color"); v != "" {
				stateColor = v
			}
			cases = append(cases, textCase{id + state, stateColor, ground(id+state, bg), 4.5})
		}
		cases = append(cases, textCase{id + " option",
			declared(css, id+" option", "color"), declared(css, id+" option", "background"), 4.5})
	}
	for _, c := range cases {
		// The chips name their severity color --sev.
		bg := strings.ReplaceAll(c.bg, "--sev)", "--crit)")
		for _, th := range theme.All() {
			p := th.Palette
			vars := map[string]string{
				"--ink": p.Ink, "--ink-2": p.Ink2, "--ink-3": p.Ink3, "--line-2": p.Line2,
				"--bone": p.Bone, "--slate": p.Slate, "--crit": p.Crit, "--high": p.High,
				"--med": p.Med, "--low": p.Low, "--safe": p.Safe, "--accent": p.Accent,
				"--manual": p.Manual, "--unavail": p.Unavail,
			}
			if got := ratio(rgbOf(t, c.fg, vars), rgbOf(t, bg, vars)); got < c.floor {
				t.Errorf("%s: %s is %.2f:1, want at least %.1f:1", th.ID, c.name, got, c.floor)
			}
		}
	}
}

// The hover ground is Ink2. The selected row has to differ from it and stand off
// the page at least as far as Ink3 does.
func TestTheSelectedRowStandsApart(t *testing.T) {
	css := cssComment.ReplaceAllString(readAsset(t, "app.css"), "")
	selected := declared(css, ".finding.active", "background")
	if hover := declared(css, ".finding:hover", "background"); selected == hover {
		t.Errorf("the selected and hovered rows share the ground %q", selected)
	}
	for _, th := range theme.All() {
		p := th.Palette
		vars := map[string]string{"--ink": p.Ink, "--ink-2": p.Ink2, "--ink-3": p.Ink3}
		ink := rgbOf(t, "var(--ink)", vars)
		got, want := ratio(rgbOf(t, selected, vars), ink), ratio(rgbOf(t, "var(--ink-3)", vars), ink)
		if got < want {
			t.Errorf("%s: the selected row is %.2f:1 against the page, want at least %.2f:1", th.ID, got, want)
		}
	}
}

// hidingRules returns the rules that stop the element of class from showing.
func hidingRules(css, class string) []string {
	// The class in the last compound of a selector, so the rule styles that
	// element and not something inside it.
	target := regexp.MustCompile(`\.` + regexp.QuoteMeta(class) + `($|[.:\[#][^\s>+~]*$)`)
	hides := regexp.MustCompile(`(^|;)\s*(display\s*:\s*none|visibility\s*:\s*(hidden|collapse)|opacity\s*:\s*0(\.0*)?)\s*(!important\s*)?(;|$)`)
	var out []string
	for _, m := range cssBlock.FindAllStringSubmatch(css, -1) {
		if !hides.MatchString(strings.TrimSpace(m[2])) {
			continue
		}
		for _, sel := range strings.Split(m[1], ",") {
			if sel = strings.TrimSpace(sel); target.MatchString(sel) {
				out = append(out, sel)
			}
		}
	}
	return out
}

// The rail is hidden on a phone, so the axes strip is the only place a domain's
// score after the safe fixes can appear there.
func TestEveryWidthShowsADomainsHeadroom(t *testing.T) {
	for _, rule := range []string{
		".axis-after { display: none; }",
		"@media (max-width: 560px) { .axis .axis-after { display: none; } }",
		".axis-after { visibility: hidden; }",
		".axis > .axis-after.x { color: red; opacity: 0 !important }",
	} {
		if len(hidingRules(rule, "axis-after")) == 0 {
			t.Errorf("hidingRules misses %q", rule)
		}
	}
	css := cssComment.ReplaceAllString(readAsset(t, "app.css"), "")
	for _, sel := range hidingRules(css, "axis-after") {
		t.Errorf("app.css hides %q, so some width shows no per-domain headroom", sel)
	}
}
