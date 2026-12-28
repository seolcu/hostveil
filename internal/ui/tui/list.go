package tui

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/seolcu/hostveil/internal/textwidth"

	"github.com/seolcu/hostveil/internal/glyph"
	"github.com/seolcu/hostveil/internal/model"
)

// listRows draws the body of the findings screen: the rail, the list and the
// detail pane side by side, each dropped when the terminal is too narrow.
func (m *appModel) listRows(budget int) []string {
	if budget <= 0 {
		return nil
	}
	railW, listW, paneW := m.bodyColumns()

	list := m.listColumn(budget, listW)
	if railW == 0 && paneW == 0 {
		return fitRows(list, budget)
	}

	widths := make([]int, 0, 3)
	cols := make([][]string, 0, 3)
	if railW > 0 {
		widths = append(widths, railW)
		cols = append(cols, m.railRows(railW, budget))
	}
	widths = append(widths, listW)
	cols = append(cols, list)
	if paneW > 0 {
		widths = append(widths, paneW)
		cols = append(cols, m.paneRows(paneW, budget))
	}
	return m.joinColumns(budget, widths, cols)
}

// paneRows is the detail column: the finding under the cursor, in full.
func (m *appModel) paneRows(w, budget int) []string {
	s := m.sty()
	if budget <= 0 {
		return nil
	}
	if len(m.active) == 0 {
		return centerRows([]string{s.dim.Render(truncate("Nothing to show.", w))}, budget)
	}
	f := m.active[m.cursor]
	body := indentRows(m.detailBodyRows(f, max(textwidth.MinWrap, min(w-2*paneInset, maxProse))), paneInset)
	out := make([]string, 0, len(body)+4)
	out = append(out, body...)
	// The divider is not indented with the rows around it: joinColumns can turn
	// its meeting with the separator into a ├ only if it reaches the column edge.
	out = append(out, "", m.ruleRowOf(w))
	out = append(out, indentRows(m.paneActionRows(f), paneInset)...)
	return m.clipRows(out, budget)
}

// paneActionRows names the keys that act on this finding from modeList. Explain
// with AI is e inside modeDetail; here e opens Export, so it is not listed.
func (m *appModel) paneActionRows(f model.Finding) []string {
	s := m.sty()
	var acts []string
	if f.IsFixable() {
		acts = append(acts, s.safe.Bold(true).Render("f")+s.safe.Render("  preview and apply the fix"))
	}
	acts = append(acts, s.accent.Bold(true).Render("enter")+s.dim.Render("  open full screen"))
	return acts
}

// emptyListRows is what the list column says when there is nothing in it: a
// filter that matched nothing, a host the scan could not fully look at, or a
// clean host. "Clean" may only be said when every domain completed.
func (m *appModel) emptyListRows(chips string, w int) []string {
	s := m.sty()
	switch {
	case m.filterActive():
		// The chips are drawn from the unfiltered report, so their presence does
		// not say whether a filter is on.
		return []string{chips, "", indentRows([]string{s.dim.Render("No findings match the filter.")}, bodyInset)[0]}
	case m.report.IncompleteDomains() > 0:
		// Wrapped: clipped at the edge it would read "No problems found in the
		// domains that", which is the claim it withholds.
		warn := lipgloss.NewStyle().Foreground(s.cHigh)
		msg := fmt.Sprintf("No problems found in the domains that ran, but %d did not complete.",
			m.report.IncompleteDomains())
		return m.wrapRows(warn, msg, max(textwidth.MinWrap, min(w-2*bodyInset, maxProse)), bodyInset)
	default:
		return indentRows([]string{s.safe.Render("No problems found. Clean.")}, bodyInset)
	}
}

// listColumn draws the findings list into the rows and columns it was given, the
// head and filter lines included.
func (m *appModel) listColumn(budget, w int) []string {
	s := m.sty()
	if budget <= 0 {
		return nil
	}

	fl := m.chipRow(w)
	if len(m.active) == 0 {
		return centerRows(m.emptyListRows(fl, w), budget)
	}

	bb := m.batchRow(w)
	chrome := 1
	if fl != "" {
		chrome++
	}
	if bb != "" {
		chrome++
	}
	visible := budget - chrome
	if visible < 1 {
		// On a frame this short the list is the only thing worth drawing.
		chrome, visible = 0, budget
	} else if chrome > 1 && visible < minChipRows {
		// The chips and the batch bar summarise the list, so they go before it
		// does, both at once.
		chrome, visible = 1, budget-1
		fl, bb = "", ""
	}

	var out []string
	head := func(shownFrom, shownTo, total int) {
		if chrome == 0 {
			return
		}
		count := fmt.Sprintf("FINDINGS · %d", len(m.active))
		if t := m.activeTotal(); t != len(m.active) {
			count = fmt.Sprintf("FINDINGS · %d/%d", len(m.active), t)
		}
		h := s.accent.Render(count)
		if n := len(m.selected); n > 0 {
			h += s.safe.Render(fmt.Sprintf("   %s %d marked", m.gl.Of(glyph.OK), n))
		}
		if total > visible {
			h += s.dim.Render(fmt.Sprintf("      %d–%d", shownFrom, shownTo))
		}
		// The chip's background starts one column left of its label, so the head
		// and the batch bar move in by one to line up with it.
		const listPad = 1
		out = append(out, indentRows([]string{h}, listPad)...)
		if fl != "" {
			out = append(out, fl)
		}
		if bb != "" {
			out = append(out, indentRows([]string{bb}, listPad)...)
		}
	}

	m.offset = scrollOffset(m.cursor, len(m.active), visible, m.offset)
	end := min(m.offset+visible, len(m.active))
	head(m.offset+1, end, len(m.active))
	for i := m.offset; i < end; i++ {
		out = append(out, m.findingRow(m.active[i], i == m.cursor, w))
	}
	return out
}

// activeTotal counts the active findings, ignoring the filter: the denominator
// of the "shown/total" indicator.
func (m *appModel) activeTotal() int {
	n := 0
	for _, f := range m.report.Findings {
		if f.Active() {
			n++
		}
	}
	return n
}

// findingRow renders one row: pick marker, severity, id, title and service. The
// cursor row is inverse-video, and the marker is shown only on rows that can be
// batch-selected. w is the width of the column the row is drawn into, which is
// narrower than the terminal beside a rail or a pane.
func (m *appModel) findingRow(f model.Finding, cursor bool, w int) string {
	s := m.sty()
	sevC := s.severityColor(f.Severity)
	gutter := lipgloss.NewStyle().Foreground(sevC).Render("▌")
	// One width for every row, measured because "·" and the tick are East
	// Asian Ambiguous.
	markW := m.markColumns()
	mark := padRight("", markW)
	if f.IsAutoFixable() {
		if m.selected[f.Key()] {
			mark = s.safe.Render(padRight(m.gl.Of(glyph.OK)+" ", markW))
		} else {
			// Safe green, as on the FIXABLE chip: Hostveil can fix this row by
			// itself.
			mark = s.safe.Render(padRight("· ", markW))
		}
	}
	sev := sevAbbr(f.Severity)
	kind := kindCell(f)

	// Budget the row from what is drawn. The service name and the ID are
	// host-supplied, so neither has a safe upper bound.
	gutterAndMark := lipgloss.Width("▌") + markW
	idW := m.idColumnWidth(w)
	body := fmt.Sprintf("%-4s %-*s %-*s ", sev, kindColumns, kind, idW, truncate(f.ID, idW))

	// The service suffix is dropped whole when it does not fit or would starve
	// the title: a name cut to "(clo…" identifies nothing. The cursor row and
	// every other row share this computation.
	const minTitleWidth = 16
	plainSuffix := serviceLabel(f)
	avail := w - gutterAndMark - lipgloss.Width(body)
	if sw := lipgloss.Width(plainSuffix); sw > avail || avail-sw < minTitleWidth {
		plainSuffix = ""
	}
	title := truncate(f.Title, avail-lipgloss.Width(plainSuffix))

	// The service is flush right on every row, whatever the gap, so the names
	// form a column that meets the pane separator.
	if gap := avail - lipgloss.Width(title) - lipgloss.Width(plainSuffix); plainSuffix != "" && gap > 0 {
		title = padRight(title, lipgloss.Width(title)+gap)
	}

	if cursor {
		// One Render over the whole row: a second colour inside the inverse
		// video reads as a rendering fault.
		return gutter + mark + s.sel.Render(padRight(body+title+plainSuffix, w-gutterAndMark))
	}

	// The severity is padded to the %-4s the budget above was computed from, or
	// "MED" and "LOW" rows come out a column short.
	return gutter + mark +
		lipgloss.NewStyle().Foreground(sevC).Render(fmt.Sprintf("%-4s", sev)) +
		s.kindStyle(f).Render(fmt.Sprintf(" %-*s", kindColumns, kind)) +
		s.dim.Render(fmt.Sprintf(" %-*s ", idW, truncate(f.ID, idW))) +
		s.bone.Render(title) + s.dim.Render(plainSuffix)
}

// kindColumns is the width of the remediation column, from the longest
// abbreviations ("review", "manual").
const kindColumns = 6

// kindCell is what the remediation column says for a row. A pending row says so
// in place of its kind, because applying its fix again would achieve nothing.
// something. "PENDING" would have cost every row on every screen a column of
// title, permanently, to carry a state most rows never enter. The full word
// is in the JSON, on the dashboard chip and in the sentence under the row,
// all three of which have the room.
func kindCell(f model.Finding) string {
	if f.Pending {
		return "PEND"
	}
	return kindAbbr(f.Remediation)
}

// kindAbbr capitalises the first letter only, as remediation names are written on
// every surface. N/A, for Unavailable, is all caps.
func kindAbbr(r model.RemediationKind) string {
	a := r.Abbr()
	if a == "n/a" || len(a) < 2 {
		return strings.ToUpper(a)
	}
	return strings.ToUpper(a[:1]) + a[1:]
}

// markColumns is the width of the pick-marker column, which is the widest of the
// three things drawn in it.
func (m *appModel) markColumns() int {
	return max(2, lipgloss.Width(m.gl.Of(glyph.OK)+" "), lipgloss.Width("· "))
}

// idColumnWidth is how wide the finding-id column is drawn for every row at once:
// the widest id on screen, at least the common case, and at most a third of the
// column so one long id cannot spend the title's room.
func (m *appModel) idColumnWidth(w int) int {
	const floor = 13
	widest := floor
	for _, f := range m.active {
		widest = max(widest, lipgloss.Width(f.ID))
	}
	return min(widest, max(floor, w/3))
}

// batchRow says what pressing `a` does now: apply the marked findings, or every
// Auto finding when nothing is marked.
func (m *appModel) batchRow(w int) string {
	s := m.sty()
	// Counted under the current filter, which is what `a` applies over. See
	// Report.AutoFixable.
	autos := len(m.report.AutoFixable(m.filter))
	switch {
	case len(m.selected) > 0:
		return clip(s.safe.Render(fmt.Sprintf("a  fix the %d marked", len(m.selected)))+
			s.dim.Render("     esc  clear marks"), w)
	case autos > 0:
		return clip(s.safe.Render(fmt.Sprintf("a  fix all %d safe", autos))+
			s.dim.Render("     space  mark one"), w)
	}
	return ""
}

// sourceLabel is the short domain name shown in the filter line. The fallback is
// for a domain added without a label.
func sourceLabel(s model.Source) string {
	if l := s.Label(); l != "" {
		return l
	}
	return s.String()
}

// filterActive reports whether the list is narrowed.
func (m *appModel) filterActive() bool {
	return m.filter.MinSeverity != nil || m.filter.Source != model.SourceUnset || m.filter.FixableOnly
}

// sevAbbr upper-cases the model's abbreviation, which is pinned to the four
// characters findingRow pads this column to.
func sevAbbr(s model.Severity) string {
	return strings.ToUpper(s.Abbr())
}

// serviceLabel is the row's service suffix. It is unstyled because the cursor row
// puts the same text inside one inverse-video Render.
func serviceLabel(f model.Finding) string {
	if f.Service == "" {
		return ""
	}
	return "  (" + f.Service + ")"
}

// scrollOffset returns a new window start that keeps cursor within the visible
// rows, clamped to the list bounds.
func scrollOffset(cursor, total, visible, offset int) int {
	if cursor < offset {
		offset = cursor
	}
	if cursor >= offset+visible {
		offset = cursor - visible + 1
	}
	if max := total - visible; offset > max {
		offset = max
	}
	if offset < 0 {
		offset = 0
	}
	return offset
}
