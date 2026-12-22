package tui

import (
	"strings"
	"testing"
	"time"

	"charm.land/lipgloss/v2"

	"github.com/seolcu/hostveil/internal/model"
)

// The tests here are about the grid: columns that start where the column above
// started, and lines that meet the lines they cross.

// columnIndex is the display column needle starts at. Neither a byte nor a rune
// index will do, because the gutter glyph is three bytes and can be two columns.
func columnIndex(row []rune, needle string) int {
	at := strings.Index(string(row), needle)
	if at < 0 {
		return -1
	}
	return lipgloss.Width(string(row)[:at])
}

// rowRunes is one rendered frame as a grid of display columns: escape sequences
// dropped, and a two-column glyph followed by cont, so that index == column in
// either width mode.
func rowRunes(t *testing.T, frame string) [][]rune {
	t.Helper()
	lines := strings.Split(frame, "\n")
	out := make([][]rune, len(lines))
	for i, l := range lines {
		var cells []rune
		for _, r := range visibleRunes(l) {
			cells = append(cells, r)
			for w := lipgloss.Width(string(r)); w > 1; w-- {
				cells = append(cells, cont)
			}
		}
		out[i] = cells
	}
	return out
}

// cont marks the second column of a double-width glyph.
const cont rune = 0

// cover is the glyph occupying column c of row r, which for the right half of a
// wide glyph is the one that starts to its left.
func cover(rows [][]rune, r, c int) rune {
	if r < 0 || r >= len(rows) || c < 0 || c >= len(rows[r]) {
		return 0
	}
	for c > 0 && rows[r][c] == cont {
		c--
	}
	return rows[r][c]
}

// arms is the box-drawing character with exactly these connections. A glyph is
// right when its arms are the neighbours that reach it.
var arms = map[[4]bool]rune{
	// up, down, left, right
	{true, true, false, false}:   '│',
	{false, true, true, true}:    '┬',
	{true, false, true, true}:    '┴',
	{true, true, false, true}:    '├',
	{true, true, true, false}:    '┤',
	{true, true, true, true}:     '┼',
	{false, false, true, true}:   '─',
	{false, false, false, false}: ' ',
}

func reachesVertically(rows [][]rune, r, c int) bool {
	return strings.ContainsRune("│┬┴├┤┼", cover(rows, r, c))
}

func reachesHorizontally(rows [][]rune, r, c int) bool {
	return strings.ContainsRune("─┬┴├┤┼", cover(rows, r, c))
}

// Every junction glyph has exactly the arms its neighbours give it: a ┬ under the
// header's rule, a ┴ over the footer's, a ├ where a rule inside a column meets the
// separator, and none of them where no separator arrives.
func TestEveryRuleMeetsTheColumnsItCrosses(t *testing.T) {
	for _, size := range []struct{ w, h int }{{120, 34}, {100, 30}} {
		m := layoutModel(size.w, size.h)
		if len(m.bodySepColumns()) == 0 {
			t.Errorf("%dx%d draws no columns at all", size.w, size.h)
			continue
		}
		rows := rowRunes(t, m.View().Content)
		for r, row := range rows {
			for c, got := range row {
				if got == cont {
					continue // the right half of a wide glyph draws nothing
				}
				reach := [4]bool{
					reachesVertically(rows, r-1, c), reachesVertically(rows, r+1, c),
					reachesHorizontally(rows, r, c-1),
					reachesHorizontally(rows, r, c+lipgloss.Width(string(got))),
				}
				n := 0
				for _, on := range reach {
					if on {
						n++
					}
				}
				// Only where three or four lines arrive. Fewer is a plain rule or
				// separator, or a │ used as punctuation.
				if n < 3 {
					continue
				}
				if want := arms[reach]; want != 0 && got != want {
					t.Errorf("%dx%d row %d col %d: drew %q where %d lines meet, want %q",
						size.w, size.h, r, c, string(got), n, string(want))
				}
			}
		}
	}
}

// At every width and height the frame is exactly the terminal, and every body row
// reaches each of its column separators.
func TestEveryArrangementHoldsItsGridAtEveryWidth(t *testing.T) {
	widths := []int{200, 160, 132, 120, 110, 100, 96, 88, 84, 80, 76, 72, 64, 56, 48, 44, 40, 36, 30}
	heights := []int{44, 34, 30, 24, 20}
	for _, w := range widths {
		for _, h := range heights {
			m := layoutModel(w, h)
			lines := strings.Split(m.View().Content, "\n")

			if len(lines) != h {
				t.Errorf("%dx%d: frame is %d rows", w, h, len(lines))
			}
			for i, line := range lines {
				if got := visibleWidth(line); got > w {
					t.Errorf("%dx%d: row %d overflows to %d columns: %q", w, h, i, got, line)
				}
			}

			rows := rowRunes(t, m.View().Content)
			cols := m.bodySepColumns()
			if len(cols) == 0 {
				continue // no columns at this size
			}
			// The body is what lies between the header's rule and the footer's,
			// the only two rows carrying ┬ and ┴.
			top, bottom := -1, len(rows)
			for i, row := range rows {
				if top == -1 && strings.ContainsRune(string(row), '┬') {
					top = i
				}
				if strings.ContainsRune(string(row), '┴') {
					bottom = i
				}
			}
			if top == -1 {
				t.Errorf("%dx%d: %d columns but no ┬ anywhere", w, h, len(cols))
				continue
			}
			for r := top + 1; r < bottom; r++ {
				for _, c := range cols {
					if c >= len(rows[r]) {
						t.Errorf("%dx%d: row %d stops at column %d, short of the separator at %d: %q",
							w, h, r, len(rows[r]), c, string(rows[r]))
						continue
					}
					if !strings.ContainsRune("│┬┴├┤┼", rows[r][c]) {
						t.Errorf("%dx%d: row %d draws %q at column %d, where the separator runs: %q",
							w, h, r, string(rows[r][c]), c, string(rows[r]))
					}
				}
			}
		}
	}
}

// The id, title and service columns start in the same place on every row. Checked
// through the rendered frame, because the caller supplies the column width.
// isolation is not the claim.
func TestEveryFindingRowPutsItsColumnsInTheSamePlace(t *testing.T) {
	fs := []model.Finding{
		model.NewFinding("cve.outdated-image", "Image has vulnerabilities that have a fix",
			model.SeverityHigh, model.SourceCVE, model.RemediationReview, model.WithService("cloud/nextcloud")),
		model.NewFinding("ssh.maxauthtries", "MaxAuthTries is higher than necessary",
			model.SeverityLow, model.SourceSSH, model.RemediationAuto),
		model.NewFinding("compose.ds006", "Container does not set no-new-privileges",
			model.SeverityMedium, model.SourceCompose, model.RemediationAuto, model.WithService("cloud/redis")),
		model.NewFinding("fileperms.shadow", "/etc/shadow is readable beyond root",
			model.SeverityMedium, model.SourceFilePerms, model.RemediationAuto, model.WithService("ops")),
	}
	m := &appModel{mode: modeList, width: 100, height: 30, selected: map[string]bool{},
		report: model.Report{Findings: fs, Score: model.ScoreReport(fs, map[model.Source]model.ScanState{
			model.SourceCVE: model.ScanDone, model.SourceSSH: model.ScanDone,
			model.SourceCompose: model.ScanDone, model.SourceFilePerms: model.ScanDone,
		})}}
	m.rebuildActive()

	const w = 90
	titleAt, endsAt := -1, -1
	for _, f := range m.active {
		row := visibleRunes(m.findingRow(f, false, w))
		title := columnIndex(row, f.Title[:12])
		if title < 0 {
			t.Fatalf("%s: the title is not in its own row: %q", f.ID, string(row))
		}
		if titleAt == -1 {
			titleAt = title
		} else if title != titleAt {
			t.Errorf("%s: title starts at column %d, the rows before it start at %d; "+
				"the id column is not one width", f.ID, title, titleAt)
		}
		if f.Service == "" {
			continue // nothing to right-align, so nothing to line up with
		}
		end := lipgloss.Width(strings.TrimRight(string(row), " "))
		if endsAt == -1 {
			endsAt = end
		} else if end != endsAt {
			t.Errorf("%s: the service ends at column %d and the rows before it end at %d; "+
				"the column is ragged", f.ID, end, endsAt)
		}
	}
}

// The history screen's labels line up too, with ids longer than the column floor.
func TestEveryHistoryRowPutsItsLabelInTheSamePlace(t *testing.T) {
	at := time.Date(2026, 7, 26, 14, 3, 0, 0, time.UTC)
	m := &appModel{mode: modeHistory, width: 100, height: 30, selected: map[string]bool{},
		checkpoints: []model.Checkpoint{
			{ID: "1", FindingID: "compose.ds018", Label: "Bind redis to loopback", CreatedAt: at, Reversible: true},
			{ID: "2", FindingID: "firewall.inactive", Label: "Enable ufw", CreatedAt: at, Reversible: true},
			{ID: "3", FindingID: "ssh.maxauthtries", Label: "Set MaxAuthTries to 3", CreatedAt: at, Reversible: false},
		}}

	idW := m.checkpointIDWidth()
	labelAt := -1
	for i, cp := range m.checkpoints {
		row := visibleRunes(m.checkpointRow(cp, false, idW))
		at := columnIndex(row, cp.Label)
		if at < 0 {
			t.Fatalf("%s: the label is not in its own row: %q", cp.FindingID, string(row))
		}
		if labelAt == -1 {
			labelAt = at
		} else if at != labelAt {
			t.Errorf("checkpoint %d: label starts at column %d, the rows before it start at %d", i, at, labelAt)
		}
	}
}

// The header's delta row is composed before the frame clips it, so a row wider
// than the terminal would lose its tail with nothing to show for it.
func TestTheHeaderComposesRowsThatFitBeforeTheFrameClipsThem(t *testing.T) {
	for _, w := range []int{200, 160, 132, 120, 100, 88, 80, 76, 64, 56, 48, 44, 40, 36, 30} {
		m := layoutModel(w, 34)
		for i, line := range strings.Split(m.deltaLine(), "\n") {
			if got := visibleWidth(line); got > w {
				t.Errorf("width %d: the delta composed row %d at %d columns; the frame will clip %d off the end",
					w, i, got, got-w)
			}
		}
	}
}

// The rail keeps a space between the meter and the number, including for "100~",
// the widest value: a domain that covered part of its ground and found nothing.
func TestTheRailKeepsTheMeterAndTheNumberApart(t *testing.T) {
	m := layoutModel(100, 40)
	var seen bool
	for _, row := range m.railRows(railWidth, 40) {
		// Runes, because the meter is drawn in multi-byte block elements.
		rs := []rune(plain(row))
		bar := -1
		for i, r := range rs {
			if r == '█' || r == '░' {
				bar = i
			}
		}
		if bar < 0 || bar+1 >= len(rs) {
			continue // a domain that did not run draws no meter
		}
		value := strings.TrimSpace(string(rs[bar+1:]))
		if value == "100~" {
			seen = true
		}
		if rs[bar+1] != ' ' {
			t.Errorf("no gap between the meter and the value %q: %q", value, string(rs))
		}
	}
	if !seen {
		t.Error("the fixture no longer contains a degraded axis scoring 100, which is the only value wide enough to close the gap")
	}
}
