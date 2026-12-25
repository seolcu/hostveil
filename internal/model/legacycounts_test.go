package model

import (
	"encoding/json"
	"testing"
)

// Older snapshots hold four count fields. Critical and High are both High now,
// and losing either would show a rise in findings that did not happen.
func TestAnOldAxisFoldsItsFourCounts(t *testing.T) {
	var a ScoreAxis
	if err := json.Unmarshal([]byte(`{"critical":1,"high":2,"medium":3,"low":4}`), &a); err != nil {
		t.Fatal(err)
	}
	for sev, want := range map[Severity]int{SeverityHigh: 3, SeverityMedium: 3, SeverityLow: 4} {
		if got := a.Count(sev); got != want {
			t.Errorf("%v count = %d, want %d", sev, got, want)
		}
	}

	// The current form must survive its own round trip.
	out, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var again ScoreAxis
	if err := json.Unmarshal(out, &again); err != nil {
		t.Fatal(err)
	}
	if again.Findings() != 10 {
		t.Errorf("round trip holds %d findings, want 10: %s", again.Findings(), out)
	}
	if err := json.Unmarshal([]byte(`{"high":"many"}`), &again); err == nil {
		t.Error("a count that is not a number was accepted")
	}
}
