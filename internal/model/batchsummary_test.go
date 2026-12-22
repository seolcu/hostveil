package model

import (
	"strings"
	"testing"
)

func TestBatchOutcomeSummary(t *testing.T) {
	score := ScoreBreakdown{Overall: 64, Applicable: true}

	for name, tc := range map[string]struct {
		out     BatchOutcome
		want    []string
		wantNot []string
	}{
		"all applied": {
			out:     BatchOutcome{Applied: []string{"a", "b"}, NewScore: score},
			want:    []string{"Applied 2", "New score: 64/100."},
			wantNot: []string{"skipped", "failed", "Interrupted"},
		},
		"skipped and failed are both named": {
			out: BatchOutcome{
				Applied: []string{"a"}, Skipped: []string{"b", "c"},
				Failed: map[string]string{"d": "boom"}, NewScore: score,
			},
			want: []string{"Applied 1", "skipped 2", "failed 1"},
		},
		"interrupted says how many were never reached": {
			out: BatchOutcome{
				Applied: []string{"a", "b"}, Skipped: []string{"c", "d", "e"},
				Interrupted: true, NewScore: score,
			},
			want: []string{"Applied 2", "skipped 3", "Interrupted; 3 of 5 were never attempted."},
		},
		"the interrupted total counts all three buckets": {
			out: BatchOutcome{
				Applied: []string{"a", "b"}, Skipped: []string{"c"},
				Failed:      map[string]string{"d": "boom", "e": "boom"},
				Interrupted: true,
			},
			want: []string{"1 of 5 were never attempted"},
		},
		"nothing applied at all": {
			out:  BatchOutcome{Skipped: []string{"a"}, NewScore: score},
			want: []string{"Applied 0", "skipped 1"},
		},
		"inapplicable score renders N/A": {
			out:     BatchOutcome{Applied: []string{"a"}, NewScore: ScoreBreakdown{Applicable: false}},
			want:    []string{"Applied 1", "New score: N/A."},
			wantNot: []string{"0/100"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := tc.out.Summary()
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("Summary() = %q, want it to contain %q", got, w)
				}
			}
			for _, w := range tc.wantNot {
				if strings.Contains(got, w) {
					t.Errorf("Summary() = %q, must not mention %q", got, w)
				}
			}
		})
	}
}

// "press h" and "hostveil history" each belong to one interface.
func TestBatchSummaryCarriesNoInterfaceDirections(t *testing.T) {
	out := BatchOutcome{Applied: []string{"a"}, Interrupted: true}
	got := out.Summary()
	for _, leak := range []string{"press", "hostveil", "history", "click", "button"} {
		if strings.Contains(strings.ToLower(got), leak) {
			t.Errorf("Summary() = %q leaks the interface-specific direction %q", got, leak)
		}
	}
}
