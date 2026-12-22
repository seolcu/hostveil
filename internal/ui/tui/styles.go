package tui

import (
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/ui/theme"
)

// styles is one theme resolved into the colors and lipgloss styles the views
// draw with. The picker rebuilds it at runtime.
type styles struct {
	cInk     color.Color
	cLine    color.Color
	cBone    color.Color
	cSlate   color.Color
	cCrit    color.Color
	cHigh    color.Color
	cMed     color.Color
	cLow     color.Color
	cSafe    color.Color
	cAccent  color.Color
	cManual  color.Color
	cUnavail color.Color

	bone  lipgloss.Style
	dim   lipgloss.Style
	safe  lipgloss.Style
	brand lipgloss.Style
	sel   lipgloss.Style
	track lipgloss.Style
	// accent draws structure: which panel this is, where the cursor is, and
	// which key does the thing. Risk is drawn in the heats only.
	accent lipgloss.Style
	// manual and unavail are kindStyle's muted colors. See the Palette doc
	// comment in internal/ui/theme.
	manual  lipgloss.Style
	unavail lipgloss.Style
}

func newStyles(t theme.Theme) *styles {
	p := t.Palette
	s := &styles{
		cInk:     lipgloss.Color(p.Ink),
		cLine:    lipgloss.Color(p.Line2),
		cBone:    lipgloss.Color(p.Bone),
		cSlate:   lipgloss.Color(p.Slate),
		cCrit:    lipgloss.Color(p.Crit),
		cHigh:    lipgloss.Color(p.High),
		cMed:     lipgloss.Color(p.Med),
		cLow:     lipgloss.Color(p.Low),
		cSafe:    lipgloss.Color(p.Safe),
		cAccent:  lipgloss.Color(p.Accent),
		cManual:  lipgloss.Color(p.Manual),
		cUnavail: lipgloss.Color(p.Unavail),
	}
	s.accent = lipgloss.NewStyle().Foreground(s.cAccent)
	s.bone = lipgloss.NewStyle().Foreground(s.cBone)
	s.dim = lipgloss.NewStyle().Foreground(s.cSlate)
	s.safe = lipgloss.NewStyle().Foreground(s.cSafe)
	s.manual = lipgloss.NewStyle().Foreground(s.cManual)
	s.unavail = lipgloss.NewStyle().Foreground(s.cUnavail)
	s.brand = lipgloss.NewStyle().Foreground(s.cBone).Bold(true)
	s.sel = lipgloss.NewStyle().Foreground(s.cBone).Background(s.cLine).Bold(true)
	s.track = lipgloss.NewStyle().Foreground(s.cLine)
	return s
}

// kindStyle colors the remediation column. It uses no heat colour, because the
// severity column on the same row does. Manual and Unavailable are muted: a host
// can carry many of them by design, and that is not an emergency.
func (s *styles) kindStyle(f model.Finding) lipgloss.Style {
	// Green here means Hostveil can deal with the finding. A pending fix is
	// written but not in force and still needs a restart.
	if f.Pending {
		return s.accent
	}
	switch f.Remediation {
	case model.RemediationAuto:
		return s.safe
	case model.RemediationReview:
		return s.accent
	case model.RemediationManual:
		return s.manual
	case model.RemediationUnavailable:
		return s.unavail
	default:
		return s.dim
	}
}

// sty returns the active styles, building them on first use so that an appModel
// built as a struct literal renders in the default theme.
func (m *appModel) sty() *styles {
	if m.st == nil {
		if m.th.ID == "" {
			m.th = theme.Default()
		}
		m.st = newStyles(m.th)
	}
	return m.st
}

// setTheme switches the palette the next render draws with.
func (m *appModel) setTheme(t theme.Theme) {
	if t.ID == "" {
		t = theme.Default()
	}
	m.th, m.st = t, newStyles(t)
}

// severityColor is the heat a severity is drawn in. cHigh is a score-band color
// that no severity uses.
func (s *styles) severityColor(sev model.Severity) color.Color {
	switch sev {
	case model.SeverityHigh:
		return s.cCrit
	case model.SeverityMedium:
		return s.cMed
	default:
		return s.cLow
	}
}

// band maps a 0-100 health score to its meter color.
func (s *styles) band(v uint8) color.Color {
	switch model.BandFor(v) {
	case model.BandGood:
		return s.cSafe
	case model.BandFair:
		return s.cMed
	case model.BandPoor:
		return s.cHigh
	default:
		return s.cCrit
	}
}

// meterGlyphWidths is how many columns a filled and an empty meter cell take. █
// is East Asian Ambiguous and is two columns under RUNEWIDTH_EASTASIAN=1, while ░
// is always one, so a meter has to be laid out in columns (as gridRow is).
func meterGlyphWidths() (on, off int) {
	return lipgloss.Width("█"), lipgloss.Width("░")
}

// meterCells is the most filled blocks a budget of width columns can hold.
func meterCells(width int) int {
	on, _ := meterGlyphWidths()
	if width < on {
		return 0
	}
	return width / on
}

// meterAtLeastOne is meter, except that a domain which ran always colors at least
// one cell. An empty track is how a skipped domain is drawn, and a score near 0
// must not look like one.
func (s *styles) meterAtLeastOne(pct uint8, width int, c color.Color, ran bool) string {
	on, _ := meterGlyphWidths()
	if cells := meterCells(width); ran && cells > 0 && width*int(pct)/100 < on {
		// Enough to light one block, which is one `on` columns wide.
		//nolint:gosec // G115: min(100, …) bounds it before the conversion
		pct = uint8(min(100, (100*on+width-1)/width))
	}
	return s.meter(pct, width, c)
}

// meter renders a segmented bar occupying exactly width terminal columns: filled
// blocks in c, the rest in the track. Callers subtract width from their own
// layout, so a narrower bar would shift everything to its right.
func (s *styles) meter(pct uint8, width int, c color.Color) string {
	if width < 1 {
		return ""
	}
	onW, offW := meterGlyphWidths()

	onCount := width * int(pct) / 100 / onW
	if maxCells := meterCells(width); onCount > maxCells {
		onCount = maxCells
	}
	rest := width - onCount*onW

	var b strings.Builder
	if onCount > 0 {
		b.WriteString(lipgloss.NewStyle().Foreground(c).Render(strings.Repeat("█", onCount)))
	}
	if offCount := rest / offW; offCount > 0 {
		b.WriteString(s.track.Render(strings.Repeat("░", offCount)))
		rest -= offCount * offW
	}
	// What whole glyphs could not cover: one column when width is odd and
	// the blocks are drawn wide.
	if rest > 0 {
		b.WriteString(strings.Repeat(" ", rest))
	}
	return b.String()
}
