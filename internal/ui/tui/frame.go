package tui

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"charm.land/lipgloss/v2"

	"github.com/seolcu/hostveil/internal/glyph"
	"github.com/seolcu/hostveil/internal/model"
)

// This file owns the shape of the screen: how a frame is assembled, how tall
// each region is, and what gives way when the terminal is too small. No mode
// composes its own frame. The chrome is measured first and the body is told how
// many rows it may use, which keeps the key hints on the last row.

// minBodyRows is how much room the findings list must keep for the full axes
// strip to be drawn. Below it the header drops to the one-line tier.
const minBodyRows = 6

// minChipRows is how many findings must stay visible for the chip row to be
// drawn.
const minChipRows = 4

// Fallback terminal size, used until the first WindowSizeMsg arrives and by
// models the tests build as struct literals.
const (
	fallbackWidth  = 80
	fallbackHeight = 24
)

type headerKind int

const (
	hdrNone    headerKind = iota // no chrome above the body at all
	hdrCompact                   // exactly one row, at every width
	hdrFull                      // gauge + axes strip + delta line
)

// header is what a mode asks for. right is the compact tier's mode marker
// ("FIX PREVIEW"); when it is empty the slot names the weakest axes.
type header struct {
	kind  headerKind
	right string
}

func noHeader() header                  { return header{kind: hdrNone} }
func compactHeader(right string) header { return header{kind: hdrCompact, right: right} }
func fullHeader() header                { return header{kind: hdrFull} }

// compose renders one whole screen, and is the only place a frame is assembled.
//
//	hdr    which header tier the mode wants. compose may downgrade hdrFull.
//	title  styled rows under the header: a modal's label.
//	hint   key bindings for the footer, pinned to the last row.
//	fill   draws the body. Called once with the number of rows it may use;
//	       fewer are padded and more are cut.
//
// The result is exactly m.height lines with no trailing newline, which would
// add a row and scroll the alt screen.
func (m *appModel) compose(hdr header, title []string, hint string, fill func(rows int) []string) string {
	m.fitSize()
	w, h := m.width, m.height

	// The footer is costed first because it must survive: it is the only place
	// the key bindings are shown.
	ftr := m.footerRows(hint)

	top := m.headerRows(hdr, len(ftr))
	// The title introduces the body, so it takes the body's margin.
	top = append(top, indentRows(title, bodyInset)...)
	if len(top) > 0 {
		top = append(top, m.rule(m.ruleRow(), "┬"))
	}

	// Shed chrome from the bottom of the header up, least informative first.
	for len(top)+len(ftr) > h && len(top) > 0 {
		top = top[:len(top)-1]
	}
	if len(ftr) > h {
		ftr = ftr[len(ftr)-h:] // keep the hints, drop the footer's rule
	}

	budget := h - len(top) - len(ftr)
	body := fitRows(fill(budget), budget)

	out := make([]string, 0, h)
	out = append(out, top...)
	out = append(out, body...)
	out = append(out, ftr...)
	for i := range out {
		out[i] = clip(out[i], w)
	}
	return strings.Join(out, "\n")
}

// fitSize substitutes a usable terminal size for an unset one, which would give
// strings.Repeat a negative count.
func (m *appModel) fitSize() {
	if m.width <= 0 {
		m.width = fallbackWidth
	}
	if m.height <= 0 {
		m.height = fallbackHeight
	}
}

// headerRows renders the requested tier, downgrading hdrFull when it would not
// leave the body enough room above a footer of footerRows.
func (m *appModel) headerRows(hdr header, footerRows int) []string {
	switch hdr.kind {
	case hdrNone:
		return nil
	case hdrFull:
		// Two tiers of full header, then the compact row. The coverage notices
		// grow with the number of domains this host could not run, so they are
		// given up before the axes strip.
		full := m.fullHeaderRows(true)
		if m.height-len(full)-1-footerRows >= minBodyRows {
			return full
		}
		if bare := m.fullHeaderRows(false); m.height-len(bare)-1-footerRows >= minBodyRows {
			return bare
		}
	}
	return []string{m.topRow(hdr.right)}
}

// fullHeaderRows is the list's header, in the dashboard's order: the brand and
// gauge, the per-axis bars, what moved since the last scan, then which domains
// were not fully covered.
func (m *appModel) fullHeaderRows(coverage bool) []string {
	s := m.sty()
	out := []string{s.safe.Render(m.gl.Of(glyph.Brand)+" ") + s.brand.Render("Hostveil") + "   " +
		m.gaugeRow(gaugeMeterWidth(m.width))}
	if d := m.deltaLine(); d != "" {
		out = append(out, d)
	}
	if coverage {
		out = append(out, m.coverageRows()...)
	}
	return out
}

// topRow is the compact tier: one row at every width. When its segments do not
// fit, the meter shrinks first and then segments are dropped from the right. The
// brand is never dropped.
func (m *appModel) topRow(right string) string {
	s := m.sty()
	brand := s.safe.Render(m.gl.Of(glyph.Brand)+" ") + s.brand.Render("Hostveil")

	if right == "" {
		right = m.axisDigest()
	}
	var segs []string
	if right != "" {
		segs = append(segs, s.dim.Render(right))
	}
	if d := m.deltaDigest(); d != "" {
		segs = append(segs, d)
	}

	const gap = "   "
	for n := len(segs); n >= 0; n-- {
		for mw := 18; mw >= 4; mw -= 2 {
			row := brand + gap + m.gaugeRow(mw)
			for _, sg := range segs[:n] {
				row += gap + sg
			}
			if lipgloss.Width(row) <= m.width {
				return row
			}
		}
	}
	return brand // not even the gauge fits; clip() guards the rest
}

// gaugeRow is "SECURITY ▊▊▊░░ 62/100" with a meter of the given width. Both
// header tiers use it.
func (m *appModel) gaugeRow(meterW int) string {
	s := m.sty()
	// Nothing ran, so there is no score. An empty meter would read as 0/100.
	if m.report.Domains != nil && !m.report.Score.Applicable {
		return s.dim.Render("SECURITY ") + s.dim.Render("N/A: no domain could be scanned")
	}
	sc := m.report.Score.Overall
	row := s.dim.Render("SECURITY ") + s.meter(sc, meterW, s.band(sc)) +
		s.brand.Render(fmt.Sprintf(" %d", sc)) + s.dim.Render("/100")
	// Headroom reports nothing when no Auto fix would move the score.
	if after, ok := m.report.Score.Headroom(); ok {
		note := s.dim.Render("   ") + s.safe.Render(fmt.Sprintf("%d after safe fixes", after))
		// Both callers put the gauge after the brand and a three-space gap. The
		// note is dropped when it does not fit in full.
		brand := m.gl.Of(glyph.Brand) + " Hostveil   "
		if lipgloss.Width(brand)+lipgloss.Width(row)+lipgloss.Width(note) <= m.width {
			row += note
		}
	}
	return row
}

// gaugeMeterWidth shrinks the full header's meter on a narrow terminal. The
// chrome is "▚ " + "Hostveil" + a three-space gap + "SECURITY " + " NNN" +
// "/100".
func gaugeMeterWidth(w int) int {
	const chrome = 2 + 8 + 3 + 9 + 4 + 4
	if w > 0 && w-chrome < 18 {
		return max(4, w-chrome)
	}
	return 18
}

// axisDigest names the two weakest applicable axes, for the compact tier.
func (m *appModel) axisDigest() string {
	var ax []model.ScoreAxis
	for _, a := range m.report.Score.Axes {
		if a.Applicable {
			ax = append(ax, a)
		}
	}
	if len(ax) == 0 {
		return ""
	}
	// Stable, so equally weak domains do not swap places between renders.
	sort.SliceStable(ax, func(i, j int) bool { return ax[i].Score < ax[j].Score })
	if len(ax) > 2 {
		ax = ax[:2]
	}
	parts := make([]string, 0, len(ax))
	for _, a := range ax {
		parts = append(parts, fmt.Sprintf("%s %d", a.ID, a.Score))
	}
	return "weakest " + strings.Join(parts, " · ")
}

// deltaDigest is deltaLine shortened for the compact tier.
func (m *appModel) deltaDigest() string {
	if !m.delta.HasChanges() {
		return ""
	}
	s := m.sty()
	var parts []string
	if n := len(m.delta.Resolved); n > 0 {
		parts = append(parts, s.safe.Render(m.gl.Of(glyph.OK)+strconv.Itoa(n)))
	}
	if n := len(m.delta.New); n > 0 {
		parts = append(parts, lipgloss.NewStyle().Foreground(s.cHigh).Render(fmt.Sprintf("+%d", n)))
	}
	if n := len(m.delta.Changed); n > 0 {
		parts = append(parts, s.bone.Render(fmt.Sprintf("~%d", n)))
	}
	return strings.Join(parts, " ")
}

// footerRows is a rule and then the key hints wrapped to the terminal width. An
// empty hint pins nothing.
func (m *appModel) footerRows(hint string) []string {
	if hint == "" {
		return nil
	}
	out := []string{m.rule(m.ruleRow(), "┴")}
	for _, line := range strings.Split(m.wrapHint(hint), "\n") {
		out = append(out, m.styleHintLine(line))
	}
	return out
}

// styleHintLine colors the key in each hint item and leaves the rest dim. Items
// are separated by three spaces, as wrapHint assumes, and the key is everything
// before the first single space ("↑/↓ move", "enter roll back").
//
// Two hints are sentences ("press any key to continue", "any other key
// cancel"), so a first word that isKeyName does not recognise stays dim.
func (m *appModel) styleHintLine(line string) string {
	s := m.sty()
	const sep = "   "
	items := strings.Split(line, sep)
	for i, item := range items {
		key, rest, ok := strings.Cut(item, " ")
		switch {
		case !ok && isKeyName(item):
			items[i] = s.accent.Render(item)
		case ok && isKeyName(key):
			items[i] = s.accent.Render(key) + s.dim.Render(" "+rest)
		default:
			items[i] = s.dim.Render(item)
		}
	}
	return strings.Join(items, s.dim.Render(sep))
}

// namedKeys are the bindings whose names are longer than one rune. A binding
// missing here loses its color and nothing else.
var namedKeys = map[string]bool{
	"enter": true, "esc": true, "space": true, "tab": true,
	"ctrl+c": true, "↑/↓": true,
}

// isKeyName reports whether tok is something the operator can press.
func isKeyName(tok string) bool {
	return namedKeys[tok] || utf8.RuneCountInString(tok) == 1
}

func (m *appModel) ruleRow() string { return m.ruleRowOf(m.width) }

// ruleRowOf is a horizontal rule exactly w columns wide. A region inside a column
// passes its own width, so the junction glyph stays the last character.
func (m *appModel) ruleRowOf(w int) string {
	return m.sty().track.Render(gridRow(w, nil, ""))
}

// gridRow draws w columns of horizontal rule with junction at each column listed
// in at. It counts columns, never glyphs: the box-drawing characters are East
// Asian Ambiguous and take two columns under RUNEWIDTH_EASTASIAN=1 (see
// internal/textwidth).
func gridRow(w int, at []int, junction string) string {
	if w < 1 {
		w = 1
	}
	mark := map[int]bool{}
	for _, c := range at {
		mark[c] = true
	}
	dashW := lipgloss.Width("─")
	junctionW := lipgloss.Width(junction)

	var b strings.Builder
	for col := 0; col < w; {
		switch {
		case mark[col] && junction != "" && col+junctionW <= w:
			b.WriteString(junction)
			col += junctionW
		case col+dashW <= w:
			b.WriteString("─")
			col += dashW
		default:
			// Half a double-width glyph is left, so end in a space.
			b.WriteString(" ")
			col++
		}
	}
	return b.String()
}

// sepWidth is what one column separator costs: one column, or two where
// ambiguous characters are drawn wide.
func sepWidth() int { return lipgloss.Width("│") }

// rule stamps junction into a full-width rule wherever the body beside it draws a
// column separator. joinColumns does the same for rules inside a column.
func (m *appModel) rule(row, junction string) string {
	cols := m.bodySepColumns()
	if len(cols) == 0 {
		return row
	}
	return m.sty().track.Render(gridRow(m.width, cols, junction))
}

// bodySepColumns is where the body will draw its column separators, counted from
// the left edge. Only the findings list has any.
func (m *appModel) bodySepColumns() []int {
	if m.mode != modeList {
		return nil
	}
	rail, list, pane := m.bodyColumns()
	if rail == 0 && pane == 0 {
		return nil
	}
	var cols []int
	x := 0
	if rail > 0 {
		cols = append(cols, rail)
		x = rail + sepWidth()
	}
	x += list
	if pane > 0 {
		cols = append(cols, x)
	}
	return cols
}

// --- row plumbing ---

// styledRows renders each line of a multi-line string separately. An empty string
// is no rows, where strings.Split would give one blank row.
func styledRows(st lipgloss.Style, text string) []string {
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = st.Render(l)
	}
	return out
}

// fitRows pads with blank rows or cuts from the end so the result is exactly n
// rows.
func fitRows(rs []string, n int) []string {
	if n <= 0 {
		return nil
	}
	if len(rs) >= n {
		return rs[:n]
	}
	out := make([]string, n)
	copy(out, rs)
	return out
}

// centerRows pads to n rows with the blanks split above and below.
func centerRows(rs []string, n int) []string {
	if n <= 0 || len(rs) >= n {
		return fitRows(rs, n)
	}
	out := make([]string, n)
	copy(out[(n-len(rs))/2:], rs)
	return out
}

// clipRows is fitRows for a body that may be longer than the frame. The last kept
// row becomes an ellipsis, so a cut does not read as the end of the text.
func (m *appModel) clipRows(rs []string, n int) []string {
	if n <= 0 {
		return nil
	}
	if len(rs) <= n {
		return rs
	}
	out := make([]string, n)
	copy(out, rs[:n])
	out[n-1] = m.sty().dim.Render("  …")
	return out
}

// scrollRows is the n-row window of rs starting at m.scroll, which it clamps. When
// more lines follow, the last row carries the mark clipRows uses.
func (m *appModel) scrollRows(rs []string, n int) []string {
	if n <= 0 {
		return nil
	}
	if len(rs) <= n {
		m.scroll = 0
		return rs
	}
	m.scroll = clamp(m.scroll, 0, len(rs)-n)
	out := make([]string, n)
	copy(out, rs[m.scroll:m.scroll+n])
	if m.scroll+n < len(rs) {
		out[n-1] = m.sty().dim.Render("  …")
	}
	return out
}

// clip cuts one rendered row to w columns, copying escape sequences through at
// zero width. truncate shortens plain text before it is styled and would count
// an SGR sequence as columns.
func clip(s string, w int) string {
	if w <= 0 {
		return ""
	}
	var b strings.Builder
	col, styled := 0, false
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			j := i
			for j < len(s) && s[j] != 'm' {
				j++
			}
			if j < len(s) {
				j++
			}
			b.WriteString(s[i:j])
			styled = true
			i = j
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		rw := lipgloss.Width(string(r))
		if col+rw > w {
			if styled {
				b.WriteString("\x1b[m") // never leave a colour open past the cut
			}
			return b.String()
		}
		b.WriteString(s[i : i+size])
		col += rw
		i += size
	}
	return s
}
