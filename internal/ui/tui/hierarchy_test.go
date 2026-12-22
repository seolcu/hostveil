package tui

import (
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
)

// Both kinds of second row, the severity mix and the reason a domain did not run,
// are branched under the domain they belong to.
func TestEverySecondRailRowIsBranchedUnderItsDomain(t *testing.T) {
	m := layoutModel(100, 44)
	rows := m.railRows(railWidth, 44)

	var pairs int
	for i, row := range rows {
		txt := plain(row)
		if strings.TrimSpace(txt) == "" {
			continue
		}
		// A first row carries a score or N/A at its right-hand end; a second
		// row is anything else that follows one.
		if i == 0 || strings.TrimSpace(plain(rows[i-1])) == "" {
			continue
		}
		if !isRailHead(plain(rows[i-1])) || isRailHead(txt) {
			continue
		}
		pairs++
		if !strings.HasPrefix(txt, railBranch) {
			t.Errorf("the row under %q is not branched under it: %q",
				strings.TrimSpace(plain(rows[i-1])), txt)
		}
	}
	if pairs < 4 {
		t.Fatalf("only %d second rows in the rail; the fixture has stopped producing them", pairs)
	}
	// A branch of spaces would pass the prefix check above and show nothing.
	if strings.TrimSpace(railBranch) == "" {
		t.Error("the branch is whitespace, so the rail is a flat list again")
	}
}

// isRailHead reports whether a rail row is a domain's own line, which ends in a
// score or N/A.
func isRailHead(txt string) bool {
	fields := strings.Fields(txt)
	if len(fields) == 0 {
		return false
	}
	last := fields[len(fields)-1]
	if last == "N/A" {
		return true
	}
	last = strings.TrimSuffix(last, "~")
	for _, r := range last {
		if r < '0' || r > '9' {
			return false
		}
	}
	return last != ""
}

// "└" can be two columns wide, and every budget for a second row has to count it
// that way.
func TestTheRailBranchIsBudgetedInColumns(t *testing.T) {
	if got := railBranchW; got != lipgloss.Width(railBranch) {
		t.Errorf("railBranchW = %d, want %d columns", got, lipgloss.Width(railBranch))
	}
	// The branched rows only: a domain's own row carries a meter.
	m := layoutModel(100, 44)
	var branched int
	for i, row := range m.railRows(railWidth, 44) {
		if !strings.HasPrefix(plain(row), railBranch) {
			continue
		}
		branched++
		if got := visibleWidth(row); got > railWidth {
			t.Errorf("branched rail row %d is %d columns, the rail is %d: %q", i, got, railWidth, plain(row))
		}
	}
	if branched < 4 {
		t.Fatalf("only %d branched rows measured", branched)
	}
}

// The full-screen detail names the finding, because no list row is above it.
func TestTheFullDetailKeepsItsHeader(t *testing.T) {
	m := layoutModel(120, 34)
	m.mode = modeDetail
	m.cursor = 0
	f := m.active[0]

	got := plain(m.View().Content)
	for _, want := range []string{strings.ToUpper(f.Severity.String()), strings.ToUpper(f.ID)} {
		if !strings.Contains(got, want) {
			t.Errorf("the full-screen detail no longer names %q; it has no list row above it to carry that:\n%s", want, got)
		}
	}
}

// Both detail renderings share one copy of the facts, so neither can lose the
// how-to or the why-no-fix note.
func TestTheDetailRenderingsShareTheirFacts(t *testing.T) {
	m := layoutModel(120, 34)
	m.cursor = 0
	f := m.active[0]

	facts := plain(strings.Join(m.detailFactsRows(f, 80), "\n"))
	if !strings.Contains(facts, "HOW TO FIX") {
		t.Fatal("the shared facts no longer carry the how-to")
	}
	for name, rows := range map[string][]string{
		"the full-screen detail": m.detailBodyRows(f, 80),
	} {
		if !strings.Contains(plain(strings.Join(rows, "\n")), "HOW TO FIX") {
			t.Errorf("%s does not carry the shared facts", name)
		}
	}
}
