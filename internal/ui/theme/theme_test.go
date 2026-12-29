package theme

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
)

var hex = regexp.MustCompile(`^#[0-9a-f]{6}$`)

// An empty role reaches lipgloss as an invalid color, and the TUI draws that
// text unstyled, so a severity could stop looking like one.
func TestPalettesComplete(t *testing.T) {
	for _, th := range All() {
		v := reflect.ValueOf(th.Palette)
		for i := 0; i < v.NumField(); i++ {
			role := v.Type().Field(i).Name
			got := v.Field(i).String()
			if !hex.MatchString(got) {
				t.Errorf("%s.%s = %q, want lowercase #rrggbb", th.ID, role, got)
			}
		}
	}
}

func TestRegistryShape(t *testing.T) {
	seen := map[string]bool{}
	for _, th := range All() {
		switch {
		case th.ID == "":
			t.Error("a theme has no ID")
		case th.ID != strings.ToLower(th.ID):
			t.Errorf("theme ID %q is not lowercase; it is typed on a command line", th.ID)
		case seen[th.ID]:
			t.Errorf("duplicate theme ID %q", th.ID)
		case th.Name == "":
			t.Errorf("theme %q has no display name", th.ID)
		}
		seen[th.ID] = true
	}
	if _, ok := Lookup(Default().ID); !ok {
		t.Errorf("Default() = %q, which is not in the registry", Default().ID)
	}
	if got, want := len(IDs()), len(All()); got != want {
		t.Errorf("IDs() has %d entries, All() has %d", got, want)
	}
}

func TestAllIsACopy(t *testing.T) {
	got := All()
	got[0] = Theme{ID: "tampered"}
	if Default().ID == "tampered" {
		t.Error("All() handed out the registry's own backing array")
	}
}

// The screenshots, the docs and the brand mark are drawn from this table.
func TestHostveilUnchanged(t *testing.T) {
	want := Palette{
		Ink: "#111113", Ink2: "#0b0b0c", Ink3: "#1c1c1f",
		Line: "#2c2c2e", Line2: "#3a3a3c",
		Bone: "#f5f5f7", Slate: "#98989d",
		Crit: "#ff6b6b", High: "#ff9f43", Med: "#f2c94c", Low: "#7d7d84",
		Safe:   "#3ccf7e",
		Accent: "#4aa3ff",
		Manual: "#b89a78", Unavail: "#9d93d6",
	}
	got, ok := Lookup("hostveil")
	if !ok {
		t.Fatal("the hostveil theme is gone")
	}
	if got.Palette != want {
		t.Errorf("hostveil palette changed:\n got %+v\nwant %+v", got.Palette, want)
	}
	if Default().ID != "hostveil" {
		t.Errorf("Default() = %q, want hostveil", Default().ID)
	}
}

// Slate, Crit, Low, Bone, Manual and Unavail differ from the values they started
// as; each comment shows the value it replaced and why.
func TestOneDarkUnchanged(t *testing.T) {
	want := Palette{
		Ink: "#282c34", Ink2: "#21252b", Ink3: "#2f343f",
		Line: "#181a1f", Line2: "#3e4451",
		Bone:  "#c8ccd4", // One Dark's fg #abb2bf, lifted for a denser view
		Slate: "#8e939a", // #7f848e was 3.73:1 on ink; #8e939b was 4.08:1 in 256 colors
		Crit:  "#ed7379", // #e06c75 was 4.38:1 on ink; #e17079 quantised to grey
		High:  "#d19a66", Med: "#e5c07b",
		Low:     "#99989a", // #79808e was 3.53:1 on ink; a TUI row needs 4.5
		Safe:    "#98c379",
		Accent:  "#61afef",
		Manual:  "#b09c74", // #b3906a was 4.30:1 in 256 colors
		Unavail: "#9c88c8", // #8f88c9 was 4.36:1 on ink
	}
	got, ok := Lookup("onedark")
	if !ok {
		t.Fatal("the onedark theme is gone")
	}
	if got.Palette != want {
		t.Errorf("onedark palette changed:\n got %+v\nwant %+v", got.Palette, want)
	}
}

func TestCSSCoversEveryTheme(t *testing.T) {
	css := CSS("nord")
	if !strings.Contains(css, ":root {") {
		t.Error("CSS has no bare :root block, so the page has no palette before script runs")
	}
	// The bare :root block paints the first frame, so it must carry the
	// requested default.
	root := css[strings.Index(css, ":root {"):strings.Index(css, `:root[data-theme=`)]
	nord, _ := Lookup("nord")
	if !strings.Contains(root, nord.Palette.Ink) {
		t.Errorf(":root block does not use the requested default's ink %s:\n%s", nord.Palette.Ink, root)
	}

	for _, th := range All() {
		sel := `:root[data-theme="` + th.ID + `"]`
		if !strings.Contains(css, sel) {
			t.Errorf("CSS has no block for %q; the picker could not switch to it", th.ID)
		}
		v := th.Palette.vars()
		for name, val := range v {
			if !strings.Contains(css, name+": "+val+";") {
				t.Errorf("CSS is missing %s: %s (theme %s)", name, val, th.ID)
			}
		}
	}
}

// With no :root palette the page would render black on white.
func TestCSSUnknownDefaultFallsBack(t *testing.T) {
	css := CSS("no-such-theme")
	if !strings.Contains(css, Default().Palette.Ink) {
		t.Error("CSS with an unknown default did not fall back to the default palette")
	}
}

func TestJSListsEveryTheme(t *testing.T) {
	js := JS("gruvbox")
	for _, th := range All() {
		if !strings.Contains(js, `id: "`+th.ID+`"`) {
			t.Errorf("theme.JS omits %q, so the picker cannot offer it", th.ID)
		}
		if !strings.Contains(js, `name: "`+th.Name+`"`) {
			t.Errorf("theme.JS omits the display name for %q", th.ID)
		}
	}
	if !strings.Contains(js, `window.HOSTVEIL_THEME_DEFAULT = "gruvbox"`) {
		t.Error("theme.JS does not carry the served default")
	}
	if !strings.Contains(js, "localStorage") {
		t.Error("theme.JS does not restore the saved choice")
	}
}
