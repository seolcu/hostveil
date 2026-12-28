package tui

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/seolcu/hostveil/internal/textwidth"

	"github.com/seolcu/hostveil/internal/glyph"
	"github.com/seolcu/hostveil/internal/model"
)

func (m *appModel) detailRows() []string {
	if len(m.active) == 0 {
		return nil
	}
	return append([]string{""},
		indentRows(m.detailBodyRows(m.active[m.cursor], m.proseWidth(bodyInset)), bodyInset)...)
}

// detailBodyRows is one finding written out, wrapped to w. The full-screen detail
// view and the detail pane both draw it.
func (m *appModel) detailBodyRows(f model.Finding, w int) []string {
	return append(m.detailHeaderRows(f, w), m.detailFactsRows(f, w)...)
}

// detailHeaderRows names the finding: severity and title, then the id, the
// remediation kind and the service.
func (m *appModel) detailHeaderRows(f model.Finding, w int) []string {
	s := m.sty()
	head := lipgloss.NewStyle().Foreground(s.severityColor(f.Severity)).Bold(true).Render(strings.ToUpper(f.Severity.String())) +
		"  " + s.brand.Render(truncate(f.Title, max(1, w-lipgloss.Width(f.Severity.String())-2)))
	idPart := strings.ToUpper(f.ID)
	remPart := strings.ToUpper(f.Remediation.String())
	svcPart := ""
	if f.Service != "" {
		svcPart = "  ·  SERVICE: " + f.Service
	}
	prefixW := lipgloss.Width(idPart + "  ·  " + remPart)
	var metaRow string
	if prefixW <= w {
		rem := w - prefixW
		metaRow = s.dim.Render(idPart+"  ·  ") + s.kindStyle(f).Render(remPart)
		if svcPart != "" && rem > 0 {
			metaRow += s.dim.Render(truncate(svcPart, rem))
		}
	} else {
		metaRow = s.dim.Render(truncate(idPart+"  ·  "+remPart+svcPart, w))
	}
	return []string{head, metaRow, ""}
}

// detailFactsRows is everything a finding says about itself: what it means, how to
// fix it, why there is no button where there is none, and the AI note.
func (m *appModel) detailFactsRows(f model.Finding, w int) []string {
	s := m.sty()
	out := styledRows(s.bone, wrap(f.Description, w))
	if f.HowToFix != "" {
		out = append(out, "", s.accent.Render("HOW TO FIX"))
		out = append(out, styledRows(s.bone, wrap(f.HowToFix, w))...)
	}
	// Under the instructions, which a reader with no fix button needs first.
	if f.WhyNoFix != "" {
		out = append(out, "", s.accent.Render("NO AUTOMATIC FIX"))
		out = append(out, styledRows(s.dim, wrap(f.WhyNoFix, w))...)
	}
	if m.aiBusy || m.aiText != "" || m.aiErr != "" {
		out = append(out, "", s.accent.Render("AI EXPLANATION (ADVISORY)"))
		switch {
		case m.aiBusy:
			out = append(out, s.dim.Render("asking the AI model…"))
		case m.aiText != "":
			out = append(out, styledRows(s.bone, wrap(m.aiText, w))...)
		default:
			out = append(out, styledRows(s.dim, wrap(m.aiErr, w))...)
		}
	}
	return out
}

func (m *appModel) previewRows() []string {
	if len(m.preview.Actions) == 0 {
		return nil
	}
	s := m.sty()
	idx := clamp(m.previewAction, 0, len(m.preview.Actions)-1)

	// The finding, its kind and the file being edited, on the screen where the
	// operator presses y.
	meta := strings.ToUpper(m.preview.FindingID + "  ·  " + m.preview.Kind.String())
	if p := m.preview.Actions[clamp(m.previewAction, 0, len(m.preview.Actions)-1)].Path; p != "" {
		meta += "  ·  " + p
	}
	out := []string{""}
	out = append(out, indentRows([]string{s.dim.Render(truncate(meta, m.proseWidth(bodyInset)))}, bodyInset)...)
	out = append(out, "")

	// Every block below sits at bodyInset, and a nested one a step further in.
	if len(m.preview.Actions) > 1 {
		out = append(out, indentRows([]string{s.dim.Render("Alternatives (press a number):")}, bodyInset)...)
		for _, a := range m.preview.Actions {
			marker := strings.Repeat(" ", stepInset)
			if a.Index == idx {
				marker = lipgloss.NewStyle().Foreground(s.cBone).Render(m.gl.Of(glyph.Cursor) + " ")
			}
			row := marker + s.bone.Render(truncate(fmt.Sprintf("[%d] %s", a.Index, a.Label),
				m.proseWidth(bodyInset)-stepInset))
			out = append(out, indentRows([]string{row}, bodyInset)...)
		}
		out = append(out, "")
	}

	a := m.preview.Actions[idx]
	if a.Benefit != "" {
		out = append(out, m.hangingRows(s.safe,
			m.gl.Of(glyph.OK)+"  ", a.Benefit, m.proseWidth(bodyInset), bodyInset)...)
		out = append(out, "")
	}
	if a.Warning != "" {
		// Wrapped, because clipping an exec action's warning cuts it after "There
		// is no rollback" and loses the reason. The continuation hangs under the
		// text.
		out = append(out, m.hangingRows(lipgloss.NewStyle().Foreground(s.cHigh),
			m.gl.Of(glyph.Warning)+"  ", a.Warning, m.proseWidth(bodyInset), bodyInset)...)
		out = append(out, "")
	}
	if a.CheckFirst != "" {
		out = append(out, indentRows([]string{s.accent.Render("BEFORE YOU APPLY")}, bodyInset)...)
		out = append(out, m.wrapRows(s.bone, a.CheckFirst, m.proseWidth(bodyInset), bodyInset)...)
		out = append(out, "")
	}

	switch a.Type {
	case "edit", "mode":
		out = append(out, indentRows(s.diffRows(a.Diff), bodyInset)...)
		if len(a.Commands) > 0 {
			out = append(out, "")
			out = append(out, indentRows([]string{s.dim.Render("Then these commands run:")}, bodyInset)...)
			for _, cmd := range a.Commands {
				out = append(out, indentRows([]string{s.dim.Render(truncate("$ "+strings.Join(cmd, " "),
					max(textwidth.MinWrap, m.width-bodyInset-stepInset)))}, bodyInset+stepInset)...)
			}
		}
		// Say whether the fix can be undone where the decision is made. An exec
		// action says so in its warning.
		out = append(out, "")
		if a.Irreversible {
			out = append(out, indentRows([]string{lipgloss.NewStyle().Foreground(s.cHigh).Render(
				m.gl.Of(glyph.Warning) + " Hostveil cannot roll this back.")}, bodyInset)...)
		} else {
			out = append(out, indentRows([]string{s.safe.Render(
				m.gl.Of(glyph.OK) + " Backed up first. You can roll it back from history (h).")}, bodyInset)...)
		}
	case "exec":
		out = append(out, indentRows([]string{s.dim.Render("These commands will run. Hostveil cannot roll them back:")}, bodyInset)...)
		for _, cmd := range a.Commands {
			out = append(out, indentRows([]string{s.dim.Render(truncate("$ "+strings.Join(cmd, " "),
				max(textwidth.MinWrap, m.width-bodyInset-stepInset)))}, bodyInset+stepInset)...)
		}
	default:
		// Never leave the apply/cancel footer with an empty body above it.
		out = append(out, indentRows([]string{
			s.dim.Render("(no preview available for action type " + a.Type + ")")}, bodyInset)...)
	}
	if a.TakesEffectOn != "" {
		out = append(out, m.wrapRows(s.dim, "Takes effect after "+a.TakesEffectOn+".", m.proseWidth(bodyInset), bodyInset)...)
	}
	return out
}

func (s *styles) diffRows(diff string) []string {
	var out []string
	for _, line := range strings.Split(strings.TrimRight(diff, "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++"):
			out = append(out, s.safe.Render(line))
		case strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---"):
			out = append(out, lipgloss.NewStyle().Foreground(s.cCrit).Render(line))
		default:
			out = append(out, s.dim.Render(line))
		}
	}
	return out
}
