package model

import "testing"

// These tests walk each const range up to its sentinel. A constant with no
// table row never appears in the All* functions, so a test that iterates those
// passes without seeing it.

func TestEverySourceConstHasATableRow(t *testing.T) {
	inAll := map[Source]bool{}
	for _, s := range AllSources() {
		inAll[s] = true
	}
	axes := map[Source]bool{}
	for _, ax := range ScoreReport(nil, nil).Axes {
		axes[ax.Source] = true
	}

	for s := SourceUnset + 1; s < sourceCount; s++ {
		if !s.Valid() {
			t.Errorf("source %d is declared but not Valid; its findings are dropped after the scan", int(s))
		}
		if s.String() == "unset" {
			t.Errorf("source %d has no String() name", int(s))
		}
		if s.Label() == "" {
			t.Errorf("source %q (%d) has no Label(); it renders as a bare integer", s, int(s))
		}
		if !inAll[s] {
			t.Errorf("source %q (%d) is missing from AllSources()", s, int(s))
		}
		if !axes[s] {
			t.Errorf("source %q (%d) has no scoring axis", s, int(s))
		}
	}

	if got := len(AllSources()); got != int(sourceCount)-1 {
		t.Errorf("AllSources has %d entries, %d domain constants declared", got, int(sourceCount)-1)
	}
	if sourceCount.Valid() || sourceCount.Label() != "" {
		t.Error("sourceCount is a sentinel and must not be a domain")
	}
}

func TestEverySeverityConstHasATableRow(t *testing.T) {
	for s := SeverityHigh; s < severityCount; s++ {
		if _, ok := severityIndex[s]; !ok {
			t.Errorf("severity %d has no severityDefs row", int(s))
			continue
		}
		if s.String() == "unknown" {
			t.Errorf("severity %d falls through String() to the miss path", int(s))
		}
		if s.Abbr() == "?" {
			t.Errorf("severity %q falls through Abbr() to the miss path", s)
		}
		if len(s.Abbr()) > 4 {
			t.Errorf("severity %q has abbreviation %q, wider than the 4-column budget the TUI pads to",
				s, s.Abbr())
		}
		if s.Penalty() <= 0 {
			t.Errorf("severity %q has penalty %d; a finding that costs nothing is not a finding",
				s, s.Penalty())
		}
		if s.Description() == "" {
			t.Errorf("severity %q has no Description(); a report's severity legend would render nothing for it", s)
		}
	}
	if got := (Severity(-1)).Description(); got == "" {
		t.Error("Severity.Description() miss path returns \"\" instead of a safe fallback")
	}
	if got := len(AllSeverities()); got != int(severityCount) {
		t.Errorf("AllSeverities has %d entries, %d constants declared", got, int(severityCount))
	}
}

func TestEveryRemediationConstHasATableRow(t *testing.T) {
	for r := RemediationUnset; r < remediationCount; r++ {
		if _, ok := remediationIndex[r]; !ok {
			t.Errorf("remediation %d has no remediationDefs row", int(r))
			continue
		}
		if r != RemediationUnset && r.String() == "unset" {
			t.Errorf("remediation %d falls through String() to the miss path", int(r))
		}
		if r != RemediationUnset && r.Label() == "Unclassified" {
			t.Errorf("remediation %q falls through Label() to the miss path", r)
		}
	}
	if got := len(AllRemediationKinds()); got != int(remediationCount) {
		t.Errorf("AllRemediationKinds has %d entries, %d constants declared", got, int(remediationCount))
	}
}

func TestEveryScanStateConstHasATableRow(t *testing.T) {
	for s := ScanPending; s < scanStateCount; s++ {
		if _, ok := scanStateIndex[s]; !ok {
			t.Errorf("scan state %d has no scanStateDefs row", int(s))
			continue
		}
		if s != ScanPending && s.String() == "pending" {
			t.Errorf("scan state %d falls through String() to the miss path", int(s))
		}
		if s.Complete() && !s.Ran() {
			t.Errorf("scan state %q is complete but did not run", s)
		}
	}
	if got := len(AllScanStates()); got != int(scanStateCount) {
		t.Errorf("AllScanStates has %d entries, %d constants declared", got, int(scanStateCount))
	}
}

// Names key the tables the dashboard is served, so a duplicate would collapse
// two constants into one.
func TestEnumNamesAreDistinct(t *testing.T) {
	t.Run("severity", func(t *testing.T) {
		assertDistinct(t, AllSeverities(), Severity.String)
		assertDistinct(t, AllSeverities(), Severity.Abbr)
	})
	t.Run("remediation", func(t *testing.T) {
		assertDistinct(t, AllRemediationKinds(), RemediationKind.String)
		assertDistinct(t, AllRemediationKinds(), RemediationKind.Label)
	})
	t.Run("scanstate", func(t *testing.T) {
		assertDistinct(t, AllScanStates(), ScanState.String)
	})
}

func assertDistinct[T comparable](t *testing.T, vals []T, name func(T) string) {
	t.Helper()
	seen := map[string]T{}
	for _, v := range vals {
		n := name(v)
		if prev, dup := seen[n]; dup {
			t.Errorf("%v and %v share the name %q", prev, v, n)
		}
		seen[n] = v
	}
}

// These values can arrive from a corrupt snapshot.
func TestEnumMissPaths(t *testing.T) {
	for _, s := range []Severity{-1, severityCount, 99} {
		if s.String() != "unknown" {
			t.Errorf("Severity(%d).String() = %q, want unknown", int(s), s.String())
		}
		if s.Abbr() != "?" {
			t.Errorf("Severity(%d).Abbr() = %q, want ?", int(s), s.Abbr())
		}
		// 0 would make an unrecognised finding free.
		if s.Penalty() != 2 {
			t.Errorf("Severity(%d).Penalty() = %d, want 2 (Medium's)", int(s), s.Penalty())
		}
	}
	for _, r := range []RemediationKind{-1, remediationCount, 99} {
		if r.String() != "unset" || r.Label() != "Unclassified" {
			t.Errorf("RemediationKind(%d) = %q/%q, want unset/Unclassified", int(r), r.String(), r.Label())
		}
		if r.IsFixable() {
			t.Errorf("RemediationKind(%d) must not offer a fix", int(r))
		}
	}
	for _, s := range []ScanState{-1, scanStateCount, 99} {
		if s.String() != "pending" {
			t.Errorf("ScanState(%d).String() = %q, want pending", int(s), s.String())
		}
		if s.Ran() || s.Complete() {
			t.Errorf("ScanState(%d): Ran=%v Complete=%v, want both false", int(s), s.Ran(), s.Complete())
		}
	}
}
