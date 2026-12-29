package tui

import (
	"math"
	"regexp"
	"strconv"
	"testing"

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

// The severity on a row that is not selected is small text on the page ground,
// so it needs 4.5:1. It is read back from the rendered row in every theme.
func TestEverySeverityLabelIsReadableOnAnUnselectedRow(t *testing.T) {
	m := modeModels(200, 40)["list"]
	for _, th := range theme.All() {
		m.setTheme(th)
		ink, err := strconv.ParseUint(th.Palette.Ink[1:], 16, 32)
		if err != nil {
			t.Fatal(err)
		}
		ground := luminance(float64(ink>>16), float64(ink>>8&0xff), float64(ink&0xff))
		for _, sev := range model.AllSeverities() {
			f := model.NewFinding("ssh.x11forwarding", "X11 forwarding is on", sev,
				model.SourceSSH, model.RemediationAuto)
			row := m.findingRow(f, false, 200)
			cell := severityCell.FindStringSubmatch(row)
			if cell == nil {
				t.Fatalf("%s: no colored severity in %q", th.ID, ansi.Strip(row))
			}
			r, _ := strconv.ParseFloat(cell[1], 64)
			g, _ := strconv.ParseFloat(cell[2], 64)
			b, _ := strconv.ParseFloat(cell[3], 64)
			text := luminance(r, g, b)
			if got := (math.Max(text, ground) + 0.05) / (math.Min(text, ground) + 0.05); got < 4.5 {
				t.Errorf("%s: %s on an unselected row is %.2f:1, want at least 4.5:1", th.ID, cell[4], got)
			}
		}
	}
}
