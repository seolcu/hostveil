package tui

import (
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/seolcu/hostveil/internal/textwidth"
)

// truncate shortens s to at most max display columns. It is for plain text before
// it is styled; clip bounds a row that already is.
func truncate(s string, max int) string { return textwidth.Truncate(s, max) }

func padRight(s string, n int) string {
	if lipgloss.Width(s) >= n || n < 0 {
		return s
	}
	return s + strings.Repeat(" ", n-lipgloss.Width(s))
}

// The margins every screen uses. A wrapped line keeps its left edge, so indent the
// rows after wrapping (indentRows, wrapRows) and never the string before it.
//
// bodyInset  the left margin of a full-screen body
// paneInset  the same inside a column, where the separator is the edge
// stepInset  a nested list under a label: options, paths, commands
const (
	bodyInset = 2
	paneInset = 1
	stepInset = 2
)

// maxProse caps a line of running text at the dashboard's measure
// (`.detail p { max-width: 74ch }`).
const maxProse = 74

// proseWidth is how wide running text is set inside a region with this margin on
// both sides.
func (m *appModel) proseWidth(inset int) int {
	return max(textwidth.MinWrap, min(m.width-2*inset, maxProse))
}

// indentRows shifts every row right. Blank rows stay blank.
func indentRows(rows []string, n int) []string {
	if n <= 0 {
		return rows
	}
	pad := strings.Repeat(" ", n)
	out := make([]string, len(rows))
	for i, r := range rows {
		if r == "" {
			out[i] = ""
			continue
		}
		out[i] = pad + r
	}
	return out
}

// wrapRows sets text to contentW columns and indents every line of it by n.
func (m *appModel) wrapRows(st lipgloss.Style, text string, contentW, n int) []string {
	if text == "" {
		return nil
	}
	return indentRows(styledRows(st, wrap(text, max(textwidth.MinWrap, contentW))), n)
}

// hangingRows is wrapRows for a block led by a marker (the ⚠ of a warning), with
// the continuation lines aligned under the text.
func (m *appModel) hangingRows(st lipgloss.Style, marker, text string, contentW, n int) []string {
	lead := lipgloss.Width(marker)
	lines := strings.Split(wrap(text, max(textwidth.MinWrap, contentW-lead)), "\n")
	out := make([]string, 0, len(lines))
	for i, l := range lines {
		if i == 0 {
			out = append(out, st.Render(marker+l))
			continue
		}
		out = append(out, st.Render(strings.Repeat(" ", lead)+l))
	}
	return indentRows(out, n)
}

func wrap(s string, width int) string { return textwidth.Wrap(s, width, "") }
