package tui

import (
	"fmt"
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/seolcu/hostveil/internal/model"
)

// chipRow is the dashboard's filter bar in one row: a count per severity, the
// fixable count, and the active filter filled in. The counts are over the
// unfiltered set, so they show what a narrowed list was narrowed from. The
// severity threshold is a range, so every chip at or above it reads as active.
func (m *appModel) chipRow(w int) string {
	s := m.sty()
	unfiltered := m.report.Select(model.Filter{})

	counts := map[model.Severity]int{}
	fixable := 0
	for _, f := range unfiltered {
		counts[f.Severity]++
		if f.IsFixable() {
			fixable++
		}
	}

	var chips []chipSpec
	for _, sev := range model.AllSeverities() {
		n := counts[sev]
		if n == 0 {
			continue // the dashboard omits a severity nothing is at, too
		}
		on := m.filter.MinSeverity != nil && sev <= *m.filter.MinSeverity
		chips = append(chips, chipSpec{fmt.Sprintf("%s %d", sevAbbr(sev), n), on, s.severityColor(sev)})
	}
	if fixable > 0 {
		// Safe green: "fixable" is a claim about safety.
		chips = append(chips, chipSpec{fmt.Sprintf("FIXABLE %d", fixable), m.filter.FixableOnly, s.cSafe})
	}
	if m.filter.Source != model.SourceUnset {
		chips = append(chips, chipSpec{strings.ToUpper(sourceLabel(m.filter.Source)), true, s.cSlate})
	}
	return m.fitChips(chips, w)
}

// chipSpec is one chip before it is drawn, while fitChips can still drop it.
type chipSpec struct {
	label string
	on    bool
	color color.Color
}

// fitChips joins the chips that fit and says how many did not. Clipping the joined
// row would turn "FIXABLE 38" into "FIXABLE 3", a different number. A chip that is
// on is never dropped, because this row is the only place an active domain filter
// is named.
func (m *appModel) fitChips(chips []chipSpec, w int) string {
	if len(chips) == 0 {
		return ""
	}
	draw := func(keep []chipSpec, dropped int) string {
		parts := make([]string, 0, len(keep))
		for _, c := range keep {
			parts = append(parts, m.chip(c.label, c.on, c.color))
		}
		row := strings.Join(parts, "  ")
		if dropped > 0 {
			row += m.overflowTail(dropped)
		}
		return row
	}
	if full := draw(chips, 0); w <= 0 || lipgloss.Width(full) <= w {
		return full
	}

	// Room for the marker is held back first, so it is never clipped.
	budget := w - overflowTailWidth
	room := budget
	keep := make([]bool, len(chips))
	for i, c := range chips {
		if !c.on {
			continue
		}
		keep[i] = true
		room -= lipgloss.Width(m.chip(c.label, c.on, c.color)) + 2
	}
	for i, c := range chips {
		if keep[i] {
			continue
		}
		cw := lipgloss.Width(m.chip(c.label, c.on, c.color)) + 2
		if room-cw < 0 {
			break // in order, so what is dropped is always a suffix of the rest
		}
		keep[i] = true
		room -= cw
	}

	out, dropped := make([]chipSpec, 0, len(chips)), 0
	for i, c := range chips {
		if keep[i] {
			out = append(out, c)
			continue
		}
		dropped++
	}
	if len(out) == 0 {
		// Every chip is wider than the column. An empty row would claim there is
		// nothing to filter by.
		return clip(draw(chips[:1], len(chips)-1), w)
	}
	return clip(draw(out, dropped), w)
}

// chip draws one filter chip, filled while it is on. The fill does not survive a
// monochrome terminal or a pipe; there the head line's narrowed count over the
// full one ("FINDINGS · 3/26") carries the state.
func (m *appModel) chip(label string, on bool, c color.Color) string {
	if on {
		return lipgloss.NewStyle().Foreground(m.sty().cInk).Background(c).Bold(true).Render(" " + label + " ")
	}
	return lipgloss.NewStyle().Foreground(c).Render(" " + label + " ")
}

// overflowTailWidth is what a caller of overflowTail holds back for it, so the
// marker is never clipped. Four columns cover "  +9".
const overflowTailWidth = 4

func (m *appModel) overflowTail(n int) string {
	return m.sty().dim.Render(fmt.Sprintf("  +%d", n))
}
