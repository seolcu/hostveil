package tui

import (
	"strings"
	"testing"

	lipgloss "charm.land/lipgloss/v2"

	"github.com/seolcu/hostveil/internal/model"
)

func rowFinding(id, service string, r model.RemediationKind) model.Finding {
	return model.NewFinding(id, "Datastore exposed on all network interfaces",
		model.SeverityHigh, model.SourceCompose, r,
		model.WithService(service))
}

// The list row says which kind a finding is, so an operator can see without opening
// it whether there is a key to press.
func TestTheListRowNamesTheRemediationKind(t *testing.T) {
	m := &appModel{width: 120, selected: map[string]bool{}}
	for _, tc := range []struct {
		kind model.RemediationKind
		want string
	}{
		{model.RemediationAuto, "Auto"},
		{model.RemediationReview, "Review"},
		{model.RemediationManual, "Manual"},
		{model.RemediationUnavailable, "N/A"},
	} {
		f := rowFinding("compose.ds018", "cloud/redis", tc.kind)
		m.active = []model.Finding{f}
		for _, cursor := range []bool{false, true} {
			got := plain(m.findingRow(f, cursor, 120))
			if !strings.Contains(got, tc.want) {
				t.Errorf("kind %v, cursor=%v: row does not say %q:\n%q",
					tc.kind, cursor, tc.want, got)
			}
		}
	}
}

// The cursor row keeps the service name, which says which container it is about.
func TestTheCursorRowStillNamesItsService(t *testing.T) {
	m := &appModel{width: 120, selected: map[string]bool{}}
	f := rowFinding("compose.ds018", "jellyfin/jellyfin", model.RemediationReview)
	m.active = []model.Finding{f}

	for _, cursor := range []bool{false, true} {
		got := plain(m.findingRow(f, cursor, 120))
		if !strings.Contains(got, "(jellyfin/jellyfin)") {
			t.Errorf("cursor=%v: the row does not name its service:\n%q", cursor, got)
		}
	}
}

// A row wider than its column pushes every column right of it off the screen, and
// the service name is host-supplied, so it has no upper bound. The cursor row is
// padded to the full width. Measured in columns with lipgloss.Width.
func TestNoRowOverrunsItsColumn(t *testing.T) {
	m := &appModel{width: 120, selected: map[string]bool{}}
	const w = 100
	for _, svc := range []string{"", "cloud/redis", strings.Repeat("very-long-", 12)} {
		f := rowFinding("compose.ds018", svc, model.RemediationManual)
		m.active = []model.Finding{f}
		for _, cursor := range []bool{false, true} {
			got := lipgloss.Width(plain(m.findingRow(f, cursor, w)))
			if got > w {
				t.Errorf("service %q, cursor=%v: row is %d columns for a budget of %d",
					svc, cursor, got, w)
			}
		}
		if got := lipgloss.Width(plain(m.findingRow(f, true, w))); got != w {
			t.Errorf("service %q: the cursor row is %d columns, so its selection bar "+
				"stops %d short of the column edge", svc, got, w-got)
		}
	}
}

// The sparkline has one glyph per saved scan and each can be two columns wide, so
// its budget has to be counted in columns.
func TestTheTrendLineFitsTheTerminal(t *testing.T) {
	var trend []model.ScorePoint
	for i := range 200 {
		trend = append(trend, model.ScorePoint{Overall: uint8(i % 101), Applicable: i%7 != 0})
	}
	for _, w := range []int{40, 60, 80, 100, 120, 151, 200} {
		m := &appModel{width: w, trend: trend}
		if got := lipgloss.Width(plain(m.trendLine())); got > w {
			t.Errorf("width %d: the trend line is %d columns", w, got)
		}
	}
}
