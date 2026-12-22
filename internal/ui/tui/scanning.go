package tui

import (
	"fmt"
	"strings"
	"time"

	"charm.land/lipgloss/v2"

	"github.com/seolcu/hostveil/internal/glyph"
	"github.com/seolcu/hostveil/internal/model"
)

// scanningRows draws the scan in progress: a bar over the domains that will run,
// one row each, and how long it has been going. There is no estimate of the time
// remaining, because nearly all of it is Trivy, whose duration depends on the
// images and on whether its database has to be downloaded.
func (m *appModel) scanningRows(n int) []string {
	s := m.sty()
	domains := m.scanDomains()
	if len(domains) == 0 {
		// Nothing has been heard yet and there was no engine to ask.
		return centerRows(m.wrapRows(s.dim, m.status, m.proseWidth(bodyInset), bodyInset), n)
	}

	// Wide enough for the longest domain name beside its state.
	width := min(m.proseWidth(bodyInset), 34)
	head := fmt.Sprintf("Scanning %d of %d domains", m.scanDone, len(domains))
	if m.scanElapsed >= time.Second {
		head += "   " + formatElapsed(m.scanElapsed)
	}

	rows := []string{
		s.brand.Render(head),
		s.meterAtLeastOne(scanPercent(m.scanDone, len(domains)), width, s.cAccent, m.scanDone > 0),
		"",
	}
	for _, src := range domains {
		rows = append(rows, m.scanDomainRow(src, width))
	}
	return centerRows(indentRows(rows, bodyInset), n)
}

// applyingRows draws the wait between confirming a fix and the engine's answer.
// It has no bar, because the engine emits nothing in between. The wait can be as
// long as a scan: a fix re-checks its whole domain, which may be Trivy's.
func (m *appModel) applyingRows(n int) []string {
	s := m.sty()
	head := "Applying…"
	if m.applyElapsed >= time.Second {
		head += "   " + formatElapsed(m.applyElapsed)
	}
	return centerRows(m.wrapRows(s.dim, head, m.proseWidth(bodyInset), bodyInset), n)
}

func scanPercent(done, total int) uint8 {
	if total <= 0 {
		return 0
	}
	//nolint:gosec // G115: done <= total, so the quotient is bounded by 100
	return uint8(min(100, done*100/total))
}

// scanDomainRow is one domain's line: a mark, its name, and where it got to, with
// the state right-aligned. The marks are the ones the coverage notices use for
// the same states. Every piece is cut before it is styled, because truncate would
// cut inside an escape sequence.
func (m *appModel) scanDomainRow(src model.Source, width int) string {
	s := m.sty()

	mark, style, note := " ", s.dim, "waiting"
	switch m.scanState[src] {
	case model.ScanRunning:
		mark, style, note = m.gl.Of(glyph.Cursor), s.bone, "scanning…"
	case model.ScanDone:
		mark, style, note = m.gl.Of(glyph.OK), s.safe, "done"
	case model.ScanSkipped:
		mark, style, note = m.gl.Of(glyph.Skipped), s.dim, "skipped"
	case model.ScanDegraded:
		mark, style, note = m.gl.Of(glyph.Partial), lipgloss.NewStyle().Foreground(s.cHigh), "partial"
	case model.ScanError:
		mark, style, note = m.gl.Of(glyph.Failed), lipgloss.NewStyle().Foreground(s.cCrit), "failed"
	case model.ScanPending:
	}

	markW := lipgloss.Width(mark) + 1
	noteW := lipgloss.Width(note)
	nameW := max(1, width-markW-noteW-1)
	name := truncate(src.Label(), nameW)
	gap := max(1, width-markW-lipgloss.Width(name)-noteW)
	return style.Render(mark+" "+name) + strings.Repeat(" ", gap) + s.dim.Render(note)
}

// formatElapsed writes a duration as seconds up to a minute, then with minutes.
func formatElapsed(d time.Duration) string {
	secs := int(d.Seconds())
	if secs < 60 {
		return fmt.Sprintf("%ds", secs)
	}
	return fmt.Sprintf("%d:%02d", secs/60, secs%60)
}
