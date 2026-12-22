package tui

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"charm.land/lipgloss/v2"

	"github.com/seolcu/hostveil/internal/glyph"
	"github.com/seolcu/hostveil/internal/model"
)

// This file draws the findings screen's columns: the domain rail, and the joining
// that puts the rail, the list and the detail pane side by side.

// Column geometry. Under about forty columns a findings row loses its title, so
// the pane is given up first, then the rail, and only then is the list squeezed.
const (
	railWidth         = 24
	minRailTotalWidth = 76
	minPaneWidth      = 34
	maxPaneWidth      = 84
	minPaneTotalWidth = 100
	minListWidth      = 40
	minListBesidePane = 56
)

// railBranch ties a domain's second row, the severity mix or the reason it did not
// run, to the name above it. It is a literal like every other grid character here:
// internal/glyph holds only marks that mean something.
const railBranch = "  └ "

// railBranchW is measured because "└" is East Asian Ambiguous. Every budget for a
// second row has to use it.
var railBranchW = lipgloss.Width(railBranch)

// bodyColumns divides the terminal between the rail, the list and the pane. A
// width of 0 means that column is not drawn. The widths plus one separator between
// each add up to exactly m.width.
func (m *appModel) bodyColumns() (rail, list, pane int) {
	sep := sepWidth()
	list = m.width
	if m.width >= minRailTotalWidth {
		rail = railWidth
		list -= rail + sep
	}
	// With no findings the pane is not drawn: the message about domains that
	// could not be looked at needs its room, and the rail says why.
	//
	// The list and the pane share what the rail leaves in the golden ratio
	// (the pane is 0.382 of it), and maxPaneWidth keeps the pane's prose near
	// the 45 to 75 characters that read best.
	if len(m.active) > 0 && m.width >= minPaneTotalWidth {
		p := clamp((list*382+500)/1000, minPaneWidth, maxPaneWidth)
		// Beside a pane the list keeps room for a title and its service, or the
		// pane is not drawn.
		if list-p-sep >= minListBesidePane {
			pane = p
			list -= pane + sep
		}
	}
	return rail, list, pane
}

// joinColumns lays rendered columns side by side, separated by a vertical rule, and
// returns exactly n rows. Each cell is clipped before it is padded, because one
// that overran would push every column to its right off the terminal.
func (m *appModel) joinColumns(n int, widths []int, cols [][]string) []string {
	track := m.sty().track
	out := make([]string, n)
	for i := range n {
		cells := make([]string, len(widths))
		for c, w := range widths {
			cell := ""
			if i < len(cols[c]) {
				cell = cols[c][i]
			}
			cells[c] = padRight(clip(cell, w), w)
		}
		var b strings.Builder
		for c, cell := range cells {
			if c > 0 {
				b.WriteString(track.Render(junction(cells[c-1], cell)))
			}
			b.WriteString(cell)
		}
		out[i] = b.String()
	}
	return out
}

// junction picks the character that joins two cells: the vertical rule, or a tee
// where one of them ends or begins with a horizontal rule of its own.
func junction(left, right string) string {
	l := endsWithRule(left)
	r := beginsWithRule(right)
	switch {
	case l && r:
		return "┼"
	case l:
		return "┤"
	case r:
		return "├"
	}
	return "│"
}

func endsWithRule(cell string) bool {
	rs := visibleRunes(cell)
	return len(rs) > 0 && rs[len(rs)-1] == '─'
}

func beginsWithRule(cell string) bool {
	rs := visibleRunes(cell)
	return len(rs) > 0 && rs[0] == '─'
}

// visibleRunes drops the escape sequences from a styled row.
func visibleRunes(s string) []rune {
	out := make([]rune, 0, len(s))
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			j := i
			for j < len(s) && s[j] != 'm' {
				j++
			}
			if j < len(s) {
				j++
			}
			i = j
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		out = append(out, r)
		i += size
	}
	return out
}

// --- domain rail ---

// railRows is every axis as a row: the score, a bar, and under it the severity mix
// or the reason the domain did not run. When rows are short it drops to one row
// per domain and then to a truncated list.
func (m *appModel) railRows(w, budget int) []string {
	s := m.sty()
	axes := presentAxes(m.report)
	if len(axes) == 0 || budget <= 0 {
		return nil
	}

	all := m.report.Select(model.Filter{})
	byDomain := map[model.Source][]model.Finding{}
	for _, f := range all {
		byDomain[f.Source] = append(byDomain[f.Source], f)
	}
	reason := map[model.Source]string{}
	state := map[model.Source]model.ScanState{}
	for _, d := range m.report.Domains {
		reason[d.Source], state[d.Source] = d.Reason, d.State
	}

	// Dense spends a second row per domain on the severity mix. A domain that did
	// not run gets its second row either way, because that row is the reason.
	dense := 1+2*len(axes) <= budget
	compactMix := m.mixIsCompact(byDomain, w-railBranchW)

	// Airy spends one more row per domain on a gap, where the budget has it: the
	// head, two rows each and one gap between each pair.
	airy := dense && 3*len(axes) <= budget

	// Built per domain, so a rail that does not fit is cut between domains. A
	// score cut from its mix would read as a domain with no findings.
	blocks := make([][]string, 0, len(axes))
	for _, ax := range axes {
		on := m.filter.Source == ax.Source
		name := sourceLabel(ax.Source)

		// "› " marks the domain the list is filtered to in text as well as in the
		// fill, which does not survive a pipe.
		marker := "  "
		if on {
			marker = s.accent.Render(m.gl.Of(glyph.Cursor) + " ")
		}

		val := ax.ValueText()
		valStyle := s.dim
		if ax.Applicable {
			valStyle = s.bone
		}

		// The value is right-aligned in a field one wider than the widest value,
		// which keeps a space between the meter and "~100".
		valW := 1 + model.ValueTextWidth
		meterW := 6
		nameW := w - 2 - meterW - 1 - valW
		if nameW < 4 {
			nameW, meterW = max(1, w-2-valW), 0
		}
		row := marker
		nm := padRight(truncate(name, nameW), nameW)
		if on {
			row += s.sel.Render(nm)
		} else if ax.Applicable {
			row += s.bone.Render(nm)
		} else {
			row += s.dim.Render(nm)
		}
		if meterW > 0 {
			// An axis that did not run gets an empty bar. Its Score is a zero
			// value's leftover and could draw a full one.
			pct, c := uint8(0), s.cLine
			if ax.Applicable {
				pct, c = min(ax.Score, 100), s.band(ax.Score)
			}
			row += " " + s.meterAtLeastOne(pct, meterW, c, ax.Applicable)
		}
		// The number takes its band's color, because a six-cell meter cannot
		// separate 0 from 8.
		if ax.Applicable {
			valStyle = lipgloss.NewStyle().Foreground(s.band(ax.Score))
		}
		row += valStyle.Render(fmt.Sprintf("%*s", valW, val))

		block := []string{row}
		switch {
		case !ax.Applicable:
			block = append(block, s.dim.Render(truncate(railBranch+strings.ToLower(state[ax.Source].String())+
				": "+reasonOr(reason[ax.Source], "did not run"), w)))
		case dense:
			// The per-axis headroom goes on the mix row, since the score row has
			// no columns to spare.
			mix := m.severityMix(byDomain[ax.Source], w-railBranchW, compactMix)
			if after, show := ax.Headroom(); show {
				// "→" is a literal because internal/glyph has no arrow, and "›"
				// already marks the filtered domain in this column.
				if note := s.dim.Render(fmt.Sprintf(" →%d", after)); lipgloss.Width(mix)+lipgloss.Width(note)+railBranchW <= w {
					mix += note
				}
			}
			block = append(block, railBranch+mix)
		}
		blocks = append(blocks, block)
	}

	head := fmt.Sprintf("DOMAINS · %d findings", len(all))
	if lipgloss.Width(head) > w {
		head = fmt.Sprintf("DOMAINS · %d", len(all))
	}
	out := []string{s.accent.Render(truncate(head, w))}
	for i, b := range blocks {
		if airy && i > 0 {
			b = append([]string{""}, b...)
		}
		// Say that the rail was cut, or it reads as a host with six domains.
		if len(out)+len(b) > budget {
			if len(out) < budget {
				out = append(out, s.dim.Render(truncate(fmt.Sprintf("%s %d more", m.gl.Of(glyph.Skipped), len(blocks)-i), w)))
			}
			break
		}
		out = append(out, b...)
	}
	return out
}

// severityMix is a domain's findings as one line of counts, most severe first, each
// in its own color. It is spelled "3 high · 1 med · 2 low", or "3H·1M·2L" when
// compact.
func (m *appModel) severityMix(fs []model.Finding, w int, compact bool) string {
	s := m.sty()
	if len(fs) == 0 {
		return s.dim.Render(truncate("clean", w))
	}

	// Dropped between terms, never through one: a truncated count is a
	// different number. The least severe terms go first.
	parts, sep := m.severityMixParts(fs, compact), s.dim.Render(" · ")
	if compact {
		sep = s.dim.Render("·")
	}
	row := ""
	for i, p := range parts {
		cand := p
		if i > 0 {
			cand = sep + p
		}
		if lipgloss.Width(row)+lipgloss.Width(cand) > w {
			break
		}
		row += cand
	}
	return row
}

// severityMixRow builds the line without fitting it to a width, because
// mixIsCompact has to measure it uncut.
func (m *appModel) severityMixRow(fs []model.Finding, compact bool) string {
	s := m.sty()
	if compact {
		return strings.Join(m.severityMixParts(fs, true), s.dim.Render("·"))
	}
	return strings.Join(m.severityMixParts(fs, false), s.dim.Render(" · "))
}

// severityMixParts is one styled term per severity present, most severe first.
func (m *appModel) severityMixParts(fs []model.Finding, compact bool) []string {
	s := m.sty()
	counts := map[model.Severity]int{}
	for _, f := range fs {
		counts[f.Severity]++
	}

	var parts []string
	for _, sev := range model.AllSeverities() {
		n := counts[sev]
		if n == 0 {
			continue
		}
		st := lipgloss.NewStyle().Foreground(s.severityColor(sev))
		if compact {
			parts = append(parts, st.Render(strconv.Itoa(n)+string([]rune(sevAbbr(sev))[0])))
			continue
		}
		parts = append(parts, st.Render(fmt.Sprintf("%d %s", n, strings.ToLower(sevAbbr(sev)))))
	}
	return parts
}

// mixIsCompact decides the spelling once for the whole rail, so the busiest domain
// is not the one row in a different shape.
func (m *appModel) mixIsCompact(byDomain map[model.Source][]model.Finding, w int) bool {
	for _, fs := range byDomain {
		if len(fs) == 0 {
			continue // "clean" is one word and fits wherever the counts would
		}
		if lipgloss.Width(m.severityMixRow(fs, false)) > w {
			return true
		}
	}
	return false
}

// presentAxes drops the axes of presence-gated domains that did not run (see
// model.Source.PresenceGated), such as Proxmox on a host that is not a node.
func presentAxes(r model.Report) []model.ScoreAxis {
	absent := map[model.Source]bool{}
	for _, d := range r.Domains {
		if d.Absent() {
			absent[d.Source] = true
		}
	}
	out := make([]model.ScoreAxis, 0, len(r.Score.Axes))
	for _, ax := range r.Score.Axes {
		if !absent[ax.Source] {
			out = append(out, ax)
		}
	}
	return out
}
