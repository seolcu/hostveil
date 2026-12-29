package tui

import (
	"fmt"
	"image/color"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/ui/theme"
)

var (
	severityCell = regexp.MustCompile(`38;2;(\d+);(\d+);(\d+)m(HIGH|MED|LOW)`)
	// foregroundRun is a truecolor foreground and the text drawn in it.
	foregroundRun = regexp.MustCompile(`38;2;(\d+);(\d+);(\d+)m([^\x1b]*)`)
)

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

// grounds256 is every ground a 256-color terminal can put under an unselected
// row: the exact Ink, which OSC 11 carries, and what a multiplexer converts it to.
func grounds256(th theme.Theme) map[string]color.Color {
	grounds := map[string]color.Color{th.Palette.Ink: lipgloss.Color(th.Palette.Ink)}
	for _, i := range indexes256(th.Palette.Ink) {
		grounds[fmt.Sprintf("xterm %d", i)] = lipgloss.ANSIColor(i)
	}
	return grounds
}

// The same on a 256-color terminal.
func TestEverySeverityLabelIsReadableIn256Colors(t *testing.T) {
	m := modeModels(200, 40)["list"]
	for _, th := range theme.All() {
		m.setTheme(th)
		grounds := grounds256(th)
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

// drawnIn is the #rrggbb a rendered row draws the run of text holding want in.
func drawnIn(t *testing.T, row, want string) string {
	t.Helper()
	for _, run := range foregroundRun.FindAllStringSubmatch(row, -1) {
		if !strings.Contains(run[4], want) {
			continue
		}
		hex := "#"
		for _, channel := range run[1:4] {
			v, _ := strconv.Atoi(channel)
			hex += fmt.Sprintf("%02x", v)
		}
		return hex
	}
	t.Fatalf("no colored run holds %q in %q", want, ansi.Strip(row))
	return ""
}

// secondaryText is the color of each kind of small text beside the title on a
// row that is not selected, and the color of the title.
func secondaryText(t *testing.T, m *appModel) (colors map[string]string, title string) {
	t.Helper()
	row := func(rem model.RemediationKind) string {
		f := model.NewFinding("ssh.x11forwarding", "X11 forwarding is on", model.SeverityLow,
			model.SourceSSH, rem)
		f.Service = "sshd"
		return m.findingRow(f, false, 200)
	}
	manual, unavail := row(model.RemediationManual), row(model.RemediationUnavailable)
	return map[string]string{
		"the finding ID":   drawnIn(t, manual, "ssh.x11forwarding"),
		"the service name": drawnIn(t, manual, "sshd"),
		"Manual":           drawnIn(t, manual, "Manual"),
		"Unavailable":      drawnIn(t, unavail, "N/A"),
	}, drawnIn(t, manual, "X11 forwarding")
}

// The ID, the service name and the muted remediation kinds need 4.5:1 on the
// page ground, and stay dimmer than the title.
func TestSecondaryTextIsReadableAndDimmerThanTheTitle(t *testing.T) {
	m := modeModels(200, 40)["list"]
	for _, th := range theme.All() {
		m.setTheme(th)
		colors, title := secondaryText(t, m)
		ink := lipgloss.Color(th.Palette.Ink)
		for what, hex := range colors {
			c := lipgloss.Color(hex)
			if got := contrastRatio(c, ink); got < 4.5 {
				t.Errorf("%s: %s (%s) is %.2f:1, want at least 4.5:1", th.ID, what, hex, got)
			}
			if luminanceOf(c) >= luminanceOf(lipgloss.Color(title)) {
				t.Errorf("%s: %s (%s) is as bright as the title (%s)", th.ID, what, hex, title)
			}
			for _, i := range indexes256(hex) {
				for name, ground := range grounds256(th) {
					if got := contrastRatio(lipgloss.ANSIColor(i), ground); got < 4.5 {
						t.Errorf("%s: %s (%s) is xterm %d in 256 colors, %.2f:1 on %s, want at least 4.5:1",
							th.ID, what, hex, i, got, name)
					}
				}
				for _, j := range indexes256(title) {
					if luminanceOf(lipgloss.ANSIColor(i)) >= luminanceOf(lipgloss.ANSIColor(j)) {
						t.Errorf("%s: %s is xterm %d, as bright as the title's xterm %d", th.ID, what, i, j)
					}
				}
			}
		}
	}
}

// A more severe label is brighter. In 256 colors LOW and HIGH are compared only as
// the CPU running the test converts them, so another CPU's result is checked only
// where the tests run on it. indexes256 would add xterm 204 to One Dark's HIGH,
// which neither amd64 nor arm64 draws.
func TestSeverityLabelsGetBrighterWithSeverity(t *testing.T) {
	m := modeModels(200, 40)["list"]
	thisCPU := func(hex string) []int { return []int{index256(hex)} }
	for _, th := range theme.All() {
		m.setTheme(th)
		hex := map[model.Severity]string{}
		for _, sev := range model.AllSeverities() {
			_, hex[sev] = unselectedSeverity(t, m, sev)
		}
		for _, pair := range []struct {
			dim, bright model.Severity
			indexes     func(string) []int
		}{
			{model.SeverityLow, model.SeverityHigh, thisCPU},
			{model.SeverityLow, model.SeverityMedium, indexes256},
			{model.SeverityHigh, model.SeverityMedium, indexes256},
		} {
			dim, bright := hex[pair.dim], hex[pair.bright]
			if luminanceOf(lipgloss.Color(dim)) >= luminanceOf(lipgloss.Color(bright)) {
				t.Errorf("%s: %s (%s) is as bright as %s (%s)", th.ID, pair.dim, dim, pair.bright, bright)
			}
			for _, i := range pair.indexes(dim) {
				for _, j := range pair.indexes(bright) {
					if luminanceOf(lipgloss.ANSIColor(i)) >= luminanceOf(lipgloss.ANSIColor(j)) {
						t.Errorf("%s: %s is xterm %d, as bright as %s at xterm %d",
							th.ID, pair.dim, i, pair.bright, j)
					}
				}
			}
		}
	}
}
