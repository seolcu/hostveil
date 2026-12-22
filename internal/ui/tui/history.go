package tui

import (
	"fmt"
	"strconv"

	"charm.land/lipgloss/v2"

	"github.com/seolcu/hostveil/internal/textwidth"

	"github.com/seolcu/hostveil/internal/glyph"
	"github.com/seolcu/hostveil/internal/model"
)

// historyRows lists every applied fix, newest first. Command fixes are dimmed:
// they are part of the record but have no file to restore.
func (m *appModel) historyRows(budget int) []string {
	s := m.sty()
	if budget <= 0 || len(m.checkpoints) == 0 {
		return nil
	}

	// A checkpoint that could not be read cannot be rolled back, and the list
	// itself cannot say so.
	warn := ""
	if m.historyWarning != "" {
		warn = lipgloss.NewStyle().Foreground(s.cHigh).
			Render(m.gl.Of(glyph.Warning) + " " + truncate(m.historyWarning, max(1, m.width-2)))
	}

	trend := m.trendLine()

	// Shed as the terminal shrinks: the trend first, then the warning, then the
	// header.
	chrome := 1
	if warn != "" {
		chrome++
	}
	if trend != "" {
		chrome++
	}
	visible := budget - chrome
	for visible < 1 && chrome > 0 {
		chrome--
		switch {
		case trend != "":
			trend = ""
		case warn != "":
			warn = ""
		}
		visible = budget - chrome
	}

	m.cpOffset = scrollOffset(m.cpCursor, len(m.checkpoints), visible, m.cpOffset)
	end := min(m.cpOffset+visible, len(m.checkpoints))

	var out []string
	if warn != "" {
		out = append(out, warn)
	}
	if trend != "" {
		out = append(out, trend)
	}
	if chrome > 0 {
		head := s.dim.Render(fmt.Sprintf("APPLIED FIXES · %d", len(m.checkpoints)))
		if len(m.checkpoints) > visible {
			head += s.dim.Render(fmt.Sprintf("      %d–%d", m.cpOffset+1, end))
		}
		out = append(out, head)
	}
	idW := m.checkpointIDWidth()
	for i := m.cpOffset; i < end; i++ {
		out = append(out, m.checkpointRow(m.checkpoints[i], i == m.cpCursor, idW))
	}
	// These rows have no severity gutter at the edge, so the whole screen takes
	// the prose margin.
	return indentRows(out, bodyInset)
}

// checkpointRow is one applied fix: when, what it was about, what it did. idW is
// the id column's width for every row.
func (m *appModel) checkpointRow(cp model.Checkpoint, cursor bool, idW int) string {
	s := m.sty()
	const whenW = 11 // "01-02 15:04"
	when := cp.CreatedAt.Local().Format("01-02 15:04")
	id := truncate(cp.FindingID, idW)
	inner := max(textwidth.MinWrap, m.width-2*bodyInset)
	// An undone fix stays in the log, marked.
	tag := ""
	if !cp.RolledBackAt.IsZero() {
		tag = "  rolled back " + cp.RolledBackAt.Local().Format("15:04")
	}
	label := truncate(cp.Label, max(1, inner-whenW-idW-2-lipgloss.Width(tag)))
	line := fmt.Sprintf("%-*s %-*s %s%s", whenW, when, idW, id, label, tag)
	if cursor {
		return s.sel.Render(padRight(line, inner))
	}
	if !cp.Reversible {
		return s.dim.Render(line)
	}
	return s.dim.Render(when+" ") + s.bone.Render(fmt.Sprintf("%-*s ", idW, id)) +
		s.bone.Render(label)
}

// checkpointIDWidth sizes that column from the entries on screen, bounded so one
// long id leaves room for the labels.
func (m *appModel) checkpointIDWidth() int {
	const floor, ceiling = 15, 24
	widest := floor
	for _, cp := range m.checkpoints {
		widest = max(widest, lipgloss.Width(cp.FindingID))
	}
	return min(widest, max(floor, min(ceiling, (m.width-2*bodyInset)/3)))
}

// rollbackRows shows the diff the rollback would revert, for a y/n answer.
func (m *appModel) rollbackRows() []string {
	if len(m.checkpoints) == 0 {
		return nil
	}
	s := m.sty()
	cp := m.checkpoints[m.cpCursor]

	out := []string{""}
	out = append(out, indentRows([]string{s.dim.Render("Restores:")}, bodyInset)...)
	for _, p := range cp.Files {
		out = append(out, indentRows([]string{s.bone.Render(truncate(p,
			max(textwidth.MinWrap, m.width-bodyInset-stepInset)))}, bodyInset+stepInset)...)
	}
	out = append(out, "")
	if cp.RestartService != "" {
		out = append(out, m.hangingRows(lipgloss.NewStyle().Foreground(s.cHigh),
			m.gl.Of(glyph.Warning)+"  ", "You may need to restart '"+cp.RestartService+"' afterwards.",
			m.proseWidth(bodyInset), bodyInset)...)
		out = append(out, "")
	}
	if cp.Diff != "" {
		out = append(out, indentRows([]string{s.dim.Render("This change will be reverted:")}, bodyInset)...)
		out = append(out, indentRows(s.diffRows(cp.Diff), bodyInset)...)
	}
	return out
}

// forceRows explains a declined rollback and what forcing it costs: the file has
// changed since Hostveil wrote it, and rollback keeps no backup of its own.
func (m *appModel) forceRows() []string {
	s := m.sty()
	out := []string{""}
	out = append(out, m.wrapRows(lipgloss.NewStyle().Foreground(s.cHigh), m.status,
		m.proseWidth(bodyInset), bodyInset)...)
	out = append(out, "")
	out = append(out, m.wrapRows(s.bone,
		"Forcing the rollback restores Hostveil's backup over the current file, discarding those changes. "+
			"Rollback writes no checkpoint of its own, so this cannot be undone.",
		m.proseWidth(bodyInset), bodyInset)...)
	if len(m.checkpoints) > 0 {
		cp := m.checkpoints[m.cpCursor]
		out = append(out, "")
		out = append(out, indentRows([]string{s.dim.Render("Would overwrite:")}, bodyInset)...)
		for _, p := range cp.Files {
			out = append(out, indentRows([]string{s.bone.Render(truncate(p,
				max(textwidth.MinWrap, m.width-bodyInset-stepInset)))}, bodyInset+stepInset)...)
		}
	}
	return out
}

// trendLine renders the score of every retained scan as one row. A single scan
// draws nothing, because one point shows no trend.
func (m *appModel) trendLine() string {
	if len(m.trend) < 2 {
		return ""
	}
	s := m.sty()

	// Keep the most recent scans when they do not all fit. The label and the two
	// scores cost about 24 columns, and each point is two columns where East
	// Asian Ambiguous characters are drawn wide.
	points := m.trend
	perPoint := lipgloss.Width("▁")
	if room := (m.width - 26) / perPoint; room > 0 && len(points) > room {
		points = points[len(points)-room:]
	}

	first, last := "N/A", "N/A"
	if p := points[0]; p.Applicable {
		first = strconv.Itoa(int(p.Overall))
	}
	if p := points[len(points)-1]; p.Applicable {
		last = strconv.Itoa(int(p.Overall))
	}

	spark := model.Sparkline(points)
	if p := points[len(points)-1]; p.Applicable {
		spark = lipgloss.NewStyle().Foreground(s.band(p.Overall)).Render(spark)
	} else {
		spark = s.dim.Render(spark)
	}
	return s.dim.Render("score  "+first+" ") + spark + s.dim.Render(" "+last)
}
