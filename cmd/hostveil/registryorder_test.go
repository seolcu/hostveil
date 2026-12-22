package main

import (
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

// Report.Domains follows registration order, so a checker in the wrong place
// shows the domains in a different order from the scoring axes. A checker that
// was never registered would show its axis as N/A, which reads as "not
// installed".
func TestCheckerRegistrationMatchesSourceOrder(t *testing.T) {
	var registered []model.Source
	for _, c := range buildRegistry().Checkers() {
		registered = append(registered, c.Source())
	}

	want := model.AllSources()
	if len(registered) != len(want) {
		t.Fatalf("buildEngine registers %d checkers, but %d domains are declared: got %v, want %v",
			len(registered), len(want), registered, want)
	}
	for i := range want {
		if registered[i] != want[i] {
			t.Errorf("checker %d is %q, but domain %d is %q; registration order must match sourceDefs",
				i, registered[i], i, want[i])
		}
	}
}
