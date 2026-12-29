package theme

import (
	"math"
	"strconv"
	"testing"
)

// relativeLuminance implements the WCAG 2.1 definition for an sRGB color.
func relativeLuminance(hex string) float64 {
	channel := func(i int) float64 {
		v, err := strconv.ParseUint(hex[i:i+2], 16, 8)
		if err != nil {
			return 0
		}
		c := float64(v) / 255
		if c <= 0.03928 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	return 0.2126*channel(1) + 0.7152*channel(3) + 0.0722*channel(5)
}

func contrast(fg, bg string) float64 {
	a, b := relativeLuminance(fg), relativeLuminance(bg)
	if a < b {
		a, b = b, a
	}
	return (a + 0.05) / (b + 0.05)
}

// Color marks severity in small text, so WCAG's 4.5:1 for normal text applies.
// Low, Manual and Unavail get 3.5:1: they must be readable without competing
// with a High finding. The TUI draws LOW on Ink, where its own test asks 4.5:1.
func TestEveryThemeMeetsTheContrastFloor(t *testing.T) {
	floors := map[string]float64{
		"bone": 4.5, "slate": 4.5,
		"crit": 4.5, "high": 4.5, "med": 4.5, "safe": 4.5,
		"low": 3.5, "manual": 3.5, "unavail": 3.5,
		"accent": 4.5,
	}
	for _, th := range All() {
		p := th.Palette
		roles := map[string]string{
			"bone": p.Bone, "slate": p.Slate,
			"crit": p.Crit, "high": p.High, "med": p.Med, "low": p.Low, "safe": p.Safe,
			"accent": p.Accent, "manual": p.Manual, "unavail": p.Unavail,
		}
		// The page, and the raised surface under hovered rows and the fix
		// preview.
		for _, bg := range []struct{ name, hex string }{{"ink", p.Ink}, {"ink-2", p.Ink2}} {
			for role, hex := range roles {
				if got := contrast(hex, bg.hex); got < floors[role] {
					t.Errorf("%s: %s (%s) on %s (%s) is %.2f:1, want at least %.1f:1",
						th.ID, role, hex, bg.name, bg.hex, got, floors[role])
				}
			}
		}
	}
}

// A hairline or meter track that blends into the page leaves the axes strip as
// loose numbers.
func TestChromeIsDistinguishable(t *testing.T) {
	for _, th := range All() {
		p := th.Palette
		// Line2 is also the ground of the TUI's cursor row and the dashboard's
		// selected row, with Bone on top.
		if got := contrast(p.Bone, p.Line2); got < 4.5 {
			t.Errorf("%s: bone (%s) on the selection ground line-2 (%s) is %.2f:1, want at least 4.5:1",
				th.ID, p.Bone, p.Line2, got)
		}
		for _, c := range []struct{ name, hex string }{{"line", p.Line}, {"line-2", p.Line2}} {
			if got := contrast(c.hex, p.Ink); got < 1.15 {
				t.Errorf("%s: %s (%s) is invisible against ink (%.2f:1)", th.ID, c.name, c.hex, got)
			}
		}
		for _, c := range []struct{ name, hex string }{{"ink-2", p.Ink2}, {"ink-3", p.Ink3}} {
			if c.hex == p.Ink {
				t.Errorf("%s: %s is identical to ink, so raised surfaces do not read as raised", th.ID, c.name)
			}
		}
		// Inline code, batch-bar buttons and hovered rail rows sit on Ink3.
		for _, fg := range []struct{ name, hex string }{
			{"bone", p.Bone}, {"safe", p.Safe}, {"med", p.Med},
		} {
			if got := contrast(fg.hex, p.Ink3); got < 4.5 {
				t.Errorf("%s: %s (%s) on ink-3 (%s) is %.2f:1, want at least 4.5:1",
					th.ID, fg.name, fg.hex, p.Ink3, got)
			}
		}
	}
}

// theme.CSS declares color-scheme: dark for every palette, and the browser draws
// checkboxes, dropdowns and scrollbars from it. The lightest page here is Nord's
// at 0.02.
func TestEveryPaletteIsDark(t *testing.T) {
	for _, th := range All() {
		if got := relativeLuminance(th.Palette.Ink); got > 0.18 {
			t.Errorf("%s: ink (%s) has luminance %.3f; too light for the "+
				"color-scheme: dark that theme.CSS emits; make color-scheme "+
				"follow the palette before adding a light theme",
				th.ID, th.Palette.Ink, got)
		}
	}
}
