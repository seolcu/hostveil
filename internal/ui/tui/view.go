package tui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/seolcu/hostveil/internal/glyph"
	"github.com/seolcu/hostveil/internal/model"
)

// View draws the whole screen. Every mode goes through compose (see frame.go).
func (m *appModel) View() tea.View {
	s := m.sty()
	m.fitSize()

	var content string
	switch m.mode {
	case modeScanning:
		content = m.compose(noHeader(), nil, "ctrl+c quit", m.scanningRows)

	case modeList:
		content = m.compose(fullHeader(), nil, m.listHintFor(), m.listRows)

	case modeDetail:
		hint := "↑/↓ scroll   esc back   q list"
		if m.aiOK {
			hint = "e explain (AI)   " + hint
		}
		if len(m.active) > 0 && m.active[m.cursor].IsFixable() {
			hint = "f apply fix   " + hint
		}
		content = m.compose(compactHeader(""), nil, hint,
			func(n int) []string { return m.scrollRows(m.detailRows(), n) })

	case modePreview:
		content = m.compose(compactHeader("FIX PREVIEW"),
			[]string{s.brand.Render(m.preview.Label)}, "y apply   n cancel   ↑/↓ scroll",
			func(n int) []string { return m.scrollRows(m.previewRows(), n) })

	case modeApplying:
		content = m.compose(compactHeader("APPLYING"),
			[]string{s.brand.Render(m.applyLabel)}, "ctrl+c quit", m.applyingRows)

	case modeMessage:
		hint := "press any key to continue"
		if m.confirmBatch != nil {
			hint = "y apply   any other key: cancel"
		} else if m.offerActivate {
			hint = "y recreate now   any other key: later"
		}
		content = m.compose(compactHeader(""), nil, hint, m.messageRows)

	case modeHistory:
		content = m.compose(compactHeader(""), nil, historyHint, m.historyRows)

	case modeRollbackConfirm:
		var title []string
		if len(m.checkpoints) > 0 {
			title = []string{s.brand.Render(m.checkpoints[m.cpCursor].Label)}
		}
		content = m.compose(compactHeader("ROLL BACK"), title, "y roll back   n cancel   ↑/↓ scroll",
			func(n int) []string { return m.scrollRows(m.rollbackRows(), n) })

	case modeForceConfirm:
		content = m.compose(compactHeader("ROLLBACK DECLINED"), nil,
			"y overwrite anyway   ↑/↓ scroll   any other key cancel",
			func(n int) []string { return m.scrollRows(m.forceRows(), n) })

	case modeTheme:
		content = m.compose(compactHeader("THEME"),
			[]string{s.brand.Render(m.th.Name)}, themeHint,
			func(n int) []string { return m.clipRows(m.themeRows(), n) })

	case modeExport:
		content = m.compose(compactHeader("EXPORT"), nil, exportHint,
			func(n int) []string { return m.clipRows(m.exportPickerRows(), n) })

	case modeExportPath:
		content = m.compose(compactHeader("EXPORT"), nil, exportPathHint,
			func(n int) []string { return m.clipRows(m.exportPathRows(), n) })

	case modeAdvice:
		content = m.compose(compactHeader("ADVISE"), nil, adviceHint,
			func(n int) []string { return m.scrollRows(m.adviceRows(), n) })

	case modeAIContext:
		content = m.compose(compactHeader("HOST DESCRIPTION"), nil, aiContextHint,
			func(n int) []string { return m.clipRows(m.aiContextRows(), n) })
	}

	// Paint the terminal background too, or its own background shows through
	// every gap. Bubble Tea resets this to the terminal's default on exit, which
	// loses a background set by an earlier escape sequence.
	return tea.View{Content: content, AltScreen: true, BackgroundColor: s.cInk}
}

// deltaLine summarises in one line what moved since the previous scan. It is
// empty when there is no previous scan to compare against.
func (m *appModel) deltaLine() string {
	if !m.delta.HasChanges() {
		return ""
	}
	s := m.sty()
	var parts []string
	if n := len(m.delta.Resolved); n > 0 {
		parts = append(parts, s.safe.Render(fmt.Sprintf("%s %d resolved", m.gl.Of(glyph.OK), n)))
	}
	if n := len(m.delta.New); n > 0 {
		parts = append(parts, lipgloss.NewStyle().Foreground(s.cHigh).Render(fmt.Sprintf("+ %d new", n)))
	}
	if n := len(m.delta.Changed); n > 0 {
		parts = append(parts, s.bone.Render(fmt.Sprintf("~ %d changed", n)))
	}
	return s.dim.Render("since last scan  ") + strings.Join(parts, s.dim.Render("   "))
}

const (
	listHint = "↑/↓ move   enter details   f fix   space select   a fix marked\n" +
		"s severity   d domain   x fixable   c clear   h history   t theme   e export   v advise   r rescan   q quit"
	emptyListHint  = "c clear   h history   t theme   e export   v advise   r rescan   q quit"
	historyHint    = "↑/↓ move   enter roll back   esc back   q list"
	themeHint      = "↑/↓ preview   enter keep   esc cancel"
	exportHint     = "↑/↓ choose   enter next   esc cancel"
	exportPathHint = "enter export   esc back"
	adviceHint     = "↑/↓ scroll   c edit host description   esc back"
	aiContextHint  = "enter save   esc cancel"
)

func (m *appModel) listHintFor() string {
	if len(m.active) == 0 {
		return emptyListHint
	}
	if m.width <= 0 {
		return listHint
	}
	return fitKeys(listKeys, m.width-2, 2)
}

// listKeys are the list screen's keys, most needed first, which is the order
// fitKeys keeps them in when the width runs out.
var listKeys = []string{
	"↑/↓ move", "enter details", "f fix", "a fix all safe", "space select", "r rescan",
	"h history", "s severity", "d domain", "x fixable", "c clear", "v advise", "e export", "t theme",
	"q quit",
}

func fitKeys(keys []string, width, maxLines int) string {
	// The last key (quit) ends the footer whatever else is left out; its room
	// is kept on the last line.
	const gap = "   "
	last := keys[len(keys)-1]
	reserve := lipgloss.Width(gap + last)
	lines := make([]string, 0, maxLines)
	cur := ""
	for _, k := range keys[:len(keys)-1] {
		next := k
		if cur != "" {
			next = cur + gap + k
		}
		room := width
		if len(lines)+1 == maxLines {
			room -= reserve
		}
		if lipgloss.Width(next) <= room {
			cur = next
			continue
		}
		if len(lines)+1 < maxLines && lipgloss.Width(k) <= width {
			lines = append(lines, cur)
			cur = k
		}
	}
	if cur == "" {
		cur = last
	} else {
		cur += gap + last
	}
	return strings.Join(append(lines, cur), "\n")
}

// messageRows draws the result of an action. It wraps each line of m.status
// separately, because textwidth.Wrap treats a newline as a space and would run
// the facts together.
func (m *appModel) messageRows(n int) []string {
	s := m.sty()
	var out []string
	for _, para := range strings.Split(m.status, "\n") {
		if strings.TrimSpace(para) == "" {
			out = append(out, "")
			continue
		}
		out = append(out, m.wrapRows(s.bone, para, m.proseWidth(bodyInset), bodyInset)...)
	}
	return centerRows(out, n)
}

// coverageRows names the domains that did not fully cover their ground, with the
// reason each gave, most severe state first. The reason is what tells a host
// without Docker from a scan that needs sudo to read the socket.
func (m *appModel) coverageRows() []string {
	s := m.sty()
	warn := lipgloss.NewStyle().Foreground(s.cHigh)
	fail := lipgloss.NewStyle().Foreground(s.cCrit)

	var errored, degraded, skipped []string
	for _, d := range m.report.Domains {
		if d.Absent() {
			continue
		}
		name := sourceLabel(d.Source)
		switch d.State {
		case model.ScanError:
			errored = append(errored, fail.Render(m.notice(m.gl.Of(glyph.Failed), name, "failed", d.Reason, "unknown error")))
		case model.ScanDegraded:
			degraded = append(degraded, warn.Render(m.notice(m.gl.Of(glyph.Partial), name, "partial", d.Reason, "covered only part of the domain")))
		case model.ScanSkipped:
			skipped = append(skipped, s.dim.Render(m.notice(m.gl.Of(glyph.Skipped), name, "skipped", d.Reason, "did not run")))
		}
	}

	rows := append(append(errored, degraded...), skipped...)
	// Capped here, because the frame's own fallback drops the whole region and
	// the first notices are the ones a reader acts on.
	if len(rows) > maxCoverageRows {
		hidden := len(rows) - (maxCoverageRows - 1)
		rows = rows[:maxCoverageRows-1]
		rows = append(rows, s.dim.Render(fmt.Sprintf("%s %d more domain(s) did not fully run; hostveil scan lists them", m.gl.Of(glyph.Skipped), hidden)))
	}
	return rows
}

// maxCoverageRows caps the coverage region so a badly covered host keeps its
// findings list on screen.
const maxCoverageRows = 3

func (m *appModel) notice(marker, name, state, reason, fallback string) string {
	head := fmt.Sprintf("%s %s %s: ", marker, name, state)
	// -1 keeps a column in hand, so a cut shows its ellipsis.
	return head + truncate(reasonOr(reason, fallback), m.width-lipgloss.Width(head)-1)
}

func reasonOr(reason, fallback string) string {
	if reason == "" {
		return fallback
	}
	return reason
}

// wrapHint reflows a key-binding hint onto as many lines as the terminal needs. It
// breaks only at the three spaces between items.
func (m *appModel) wrapHint(hint string) string {
	const sep = "   "
	if m.width <= 0 {
		return hint
	}
	var out []string
	for _, para := range strings.Split(hint, "\n") {
		cur := ""
		for _, item := range strings.Split(para, sep) {
			cand := item
			if cur != "" {
				cand = cur + sep + item
			}
			if lipgloss.Width(cand) > m.width && cur != "" {
				out = append(out, cur)
				cur = item
				continue
			}
			cur = cand
		}
		if cur != "" {
			out = append(out, cur)
		}
	}
	return strings.Join(out, "\n")
}
