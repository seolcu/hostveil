package tui

import (
	"fmt"
	"image/color"
	"math"
	"regexp"
	"strconv"
	"testing"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/ui/theme"
)

var severityCell = regexp.MustCompile(`38;2;(\d+);(\d+);(\d+)m(HIGH|MED|LOW)`)

// luminance is the WCAG 2.1 relative luminance of 8-bit sRGB channels.
func luminance(r, g, b float64) float64 {
	channel := func(v float64) float64 {
		if v /= 255; v <= 0.04045 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*channel(r) + 0.7152*channel(g) + 0.0722*channel(b)
}

// luminanceOf is luminance for a color.
func luminanceOf(c color.Color) float64 {
	r, g, b, _ := c.RGBA()
	return luminance(float64(r>>8), float64(g>>8), float64(b>>8))
}

func contrastRatio(a, b color.Color) float64 {
	x, y := luminanceOf(a), luminanceOf(b)
	return (math.Max(x, y) + 0.05) / (math.Min(x, y) + 0.05)
}

// unselectedSeverity is the severity label of a rendered row that is not selected,
// and the #rrggbb it is drawn in.
func unselectedSeverity(t *testing.T, m *appModel, sev model.Severity) (label, hex string) {
	t.Helper()
	f := model.NewFinding("ssh.x11forwarding", "X11 forwarding is on", sev,
		model.SourceSSH, model.RemediationAuto)
	row := m.findingRow(f, false, 200)
	cell := severityCell.FindStringSubmatch(row)
	if cell == nil {
		t.Fatalf("%s: no colored severity in %q", m.th.ID, ansi.Strip(row))
	}
	hex = "#"
	for _, channel := range cell[1:4] {
		v, _ := strconv.Atoi(channel)
		hex += fmt.Sprintf("%02x", v)
	}
	return cell[4], hex
}

// The severity on a row that is not selected is small text on the page ground,
// so it needs 4.5:1. It is read back from the rendered row in every theme.
func TestEverySeverityLabelIsReadableOnAnUnselectedRow(t *testing.T) {
	m := modeModels(200, 40)["list"]
	for _, th := range theme.All() {
		m.setTheme(th)
		for _, sev := range model.AllSeverities() {
			label, hex := unselectedSeverity(t, m, sev)
			if got := contrastRatio(lipgloss.Color(hex), lipgloss.Color(th.Palette.Ink)); got < 4.5 {
				t.Errorf("%s: %s on an unselected row is %.2f:1, want at least 4.5:1", th.ID, label, got)
			}
		}
	}
}

// The same on a 256-color terminal. The page ground goes out as the exact Ink in
// OSC 11, and a multiplexer in between can convert it too, so both grounds count.
func TestEverySeverityLabelIsReadableIn256Colors(t *testing.T) {
	m := modeModels(200, 40)["list"]
	for _, th := range theme.All() {
		m.setTheme(th)
		grounds := map[string]color.Color{th.Palette.Ink: lipgloss.Color(th.Palette.Ink)}
		for _, i := range indexes256(th.Palette.Ink) {
			grounds[fmt.Sprintf("xterm %d", i)] = lipgloss.ANSIColor(i)
		}
		for _, sev := range model.AllSeverities() {
			label, hex := unselectedSeverity(t, m, sev)
			for _, i := range indexes256(hex) {
				for name, ground := range grounds {
					if got := contrastRatio(lipgloss.ANSIColor(i), ground); got < 4.5 {
						t.Errorf("%s: %s (%s) is xterm %d in 256 colors, %.2f:1 on %s, want at least 4.5:1",
							th.ID, label, hex, i, got, name)
					}
				}
			}
		}
	}
}
