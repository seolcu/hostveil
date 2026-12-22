package tui

import (
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/seolcu/hostveil/internal/core"
	"github.com/seolcu/hostveil/internal/glyph"
	"github.com/seolcu/hostveil/internal/ui/theme"
)

// themeRows is the color-theme picker. Moving the cursor restyles the whole frame.
func (m *appModel) themeRows() []string {
	s := m.sty()
	out := []string{""}

	all := theme.All()
	// A row is "› ", an 18-column name, a two-space gap and five two-column
	// swatches. The swatch is dropped whole when it does not fit.
	const nameW, swatchW = 18, 10
	showSwatch := m.width >= 2+nameW+2+swatchW
	for i, t := range all {
		marker := "  "
		if i == m.themeCursor {
			marker = lipgloss.NewStyle().Foreground(s.cBone).Render(m.gl.Of(glyph.Cursor) + " ")
		}
		name := padRight(truncate(t.Name, max(1, min(nameW, m.width-2))), nameW)
		row := marker
		if i == m.themeCursor {
			row += s.sel.Render(name)
		} else {
			row += s.bone.Render(name)
		}
		if showSwatch {
			row += "  " + swatch(t)
		}
		out = append(out, row)
	}

	out = append(out, "")
	out = append(out, m.wrapRows(s.dim, "Colors mean the same thing in every theme: the severity steps, "+
		"the score bands, and safety. Everything else is chrome.", m.proseWidth(bodyInset), bodyInset)...)
	return out
}

// exportFormatNote says what a format is for, which core.FormatInfo does not
// carry.
func exportFormatNote(id string) string {
	switch id {
	case "json":
		return "For another program to read."
	case "sarif":
		return "For CI and code-scanning tools."
	case "markdown":
		return "Plain-language report, for you or a colleague."
	default:
		return ""
	}
}

// exportPickerRows is the export-format picker.
func (m *appModel) exportPickerRows() []string {
	s := m.sty()
	out := []string{""}

	formats := core.ExportFormats()
	const nameW = 20
	maxName := max(1, min(nameW, m.width-2*bodyInset-stepInset))
	for i, f := range formats {
		marker := strings.Repeat(" ", stepInset)
		if i == m.exportCursor {
			marker = lipgloss.NewStyle().Foreground(s.cBone).Render(m.gl.Of(glyph.Cursor) + " ")
		}
		name := padRight(truncate(f.Label, maxName), maxName)
		row := marker
		if i == m.exportCursor {
			row += s.sel.Render(name)
		} else {
			row += s.bone.Render(name)
		}
		out = append(out, indentRows([]string{row}, bodyInset)...)
	}

	out = append(out, "")
	if m.exportCursor >= 0 && m.exportCursor < len(formats) {
		out = append(out, m.wrapRows(s.dim, exportFormatNote(formats[m.exportCursor].ID), m.proseWidth(bodyInset), bodyInset)...)
	}
	return out
}

// exportPathRows shows the destination field with a visible cursor.
func (m *appModel) exportPathRows() []string {
	s := m.sty()
	out := []string{""}
	out = append(out, indentRows([]string{s.dim.Render("Save to:")}, bodyInset)...)
	out = append(out, m.inputRow(m.exportPath, m.exportPathCursor))
	out = append(out, "")
	out = append(out, m.wrapRows(s.dim, "Every character is editable; this is only a starting point.",
		m.proseWidth(bodyInset), bodyInset)...)
	return out
}

// adviceRows is the whole-scan advisory: the benefit and cost listing that every
// Advise call carries with or without AI, the AI verdict, and the host description
// it was judged against.
func (m *appModel) adviceRows() []string {
	s := m.sty()
	w := m.proseWidth(bodyInset)
	out := []string{""}

	desc := m.aiContext
	if desc == "" {
		out = append(out, m.wrapRows(s.dim, "No host description saved; press c to add one so a "+
			"verdict can be judged for this host specifically.", w, bodyInset)...)
	} else {
		out = append(out, indentRows([]string{s.accent.Render("THIS HOST")}, bodyInset)...)
		out = append(out, m.wrapRows(s.bone, desc, w, bodyInset)...)
	}
	out = append(out, "")

	out = append(out, indentRows([]string{s.accent.Render("FIXABLE FINDINGS")}, bodyInset)...)
	out = append(out, m.wrapRows(s.bone, m.advice.Plain, w, bodyInset)...)

	if m.adviceBusy || m.advice.AI != "" || m.advice.AIError != "" {
		out = append(out, "", indentRows([]string{s.accent.Render("AI VERDICT (ADVISORY)")}, bodyInset)[0])
		switch {
		case m.adviceBusy:
			out = append(out, indentRows([]string{s.dim.Render("asking the local AI model…")}, bodyInset)...)
		case m.advice.AI != "":
			out = append(out, m.wrapRows(s.bone, m.advice.AI, w, bodyInset)...)
		default:
			out = append(out, m.wrapRows(s.dim, m.advice.AIError, w, bodyInset)...)
		}
	}
	return out
}

// aiContextRows is the host-description editor.
func (m *appModel) aiContextRows() []string {
	s := m.sty()
	out := []string{""}
	out = append(out, m.wrapRows(s.dim,
		"Describe this host in one line; its purpose, and whether it favors staying current or staying stable:",
		m.proseWidth(bodyInset), bodyInset)...)
	out = append(out, m.inputRow(m.aiContextText, m.aiContextCursor))
	out = append(out, "")
	out = append(out, m.wrapRows(s.dim, "Used by every AI explanation from here on, on every screen.",
		m.proseWidth(bodyInset), bodyInset)...)
	return out
}

// inputRow draws one editable line under its prompt, panning it so the caret stays
// visible when the text is wider than the terminal.
func (m *appModel) inputRow(buf []rune, cursor int) string {
	s := m.sty()
	cursor = clamp(cursor, 0, len(buf))
	avail := max(4, m.width-2*bodyInset-stepInset)

	at := " "
	if cursor < len(buf) {
		at = string(buf[cursor])
	}
	atW := lipgloss.Width(at)

	// Keep the cursor inside [start, end), measured in display columns.
	start := cursor
	used := atW
	for start > 0 {
		w := lipgloss.Width(string(buf[start-1]))
		if used+w > avail {
			break
		}
		start--
		used += w
	}
	end := cursor
	if cursor < len(buf) {
		end = cursor + 1
	}
	for end < len(buf) {
		w := lipgloss.Width(string(buf[end]))
		if used+w > avail {
			break
		}
		used += w
		end++
	}

	before := string(buf[start:cursor])
	after := ""
	if cursor < end && cursor < len(buf) {
		after = string(buf[cursor+1 : end])
	}
	row := s.bone.Render(before) + s.sel.Render(at) + s.bone.Render(after)
	return indentRows([]string{row}, bodyInset+stepInset)[0]
}

// swatch previews the five colors that carry meaning, in that theme's palette.
func swatch(t theme.Theme) string {
	var b strings.Builder
	for _, hex := range []string{t.Palette.Crit, t.Palette.High, t.Palette.Med, t.Palette.Low, t.Palette.Safe} {
		b.WriteString(lipgloss.NewStyle().Foreground(lipgloss.Color(hex)).Render("██"))
	}
	return b.String()
}
