package core

import (
	"context"
	"slices"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
)

// A plan that names more domains than the scan runs leaves the progress bar short
// of its end, which reads as a hang.
func TestThePlanNamesTheDomainsTheScanActuallyRuns(t *testing.T) {
	sources := []model.Source{model.SourceSSH, model.SourceFirewall, model.SourceSysctl, model.SourceUpdates}
	checkers := make([]check.Checker, 0, len(sources))
	for _, src := range sources {
		checkers = append(checkers, &stubChecker{src: src})
	}
	e := New(Config{Registry: check.NewRegistry(checkers...), Store: history.NewStore(t.TempDir())})

	for _, tc := range []struct {
		name string
		opts ScanOptions
	}{
		{"a full scan", ScanOptions{}},
		{"one domain", ScanOptions{Only: []model.Source{model.SourceSysctl}}},
		{"two domains", ScanOptions{Only: []model.Source{model.SourceUpdates, model.SourceSSH}}},
		{"a domain this engine does not have", ScanOptions{Only: []model.Source{model.SourceCVE}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			planned := e.PlannedDomains(tc.opts)

			events := make(chan model.ScanEvent, 64)
			done := make(chan []model.Source)
			go func() {
				var terminal []model.Source
				for ev := range events {
					if ev.State != model.ScanRunning {
						terminal = append(terminal, ev.Source)
					}
				}
				done <- terminal
			}()
			e.ScanWith(context.Background(), events, tc.opts)
			close(events)
			ran := <-done

			slices.Sort(planned)
			slices.Sort(ran)
			if !slices.Equal(planned, ran) {
				t.Errorf("planned %v, ran %v: a progress bar built on this plan would stop short or overrun", planned, ran)
			}
		})
	}
}

// The terminal lists the waiting domains in this order.
func TestThePlanKeepsRegistryOrder(t *testing.T) {
	sources := []model.Source{model.SourceUpdates, model.SourceSSH, model.SourceSysctl}
	checkers := make([]check.Checker, 0, len(sources))
	for _, src := range sources {
		checkers = append(checkers, &stubChecker{src: src})
	}
	e := New(Config{Registry: check.NewRegistry(checkers...), Store: history.NewStore(t.TempDir())})
	if got := e.PlannedDomains(ScanOptions{}); !slices.Equal(got, sources) {
		t.Errorf("PlannedDomains = %v, want the registry's own order %v", got, sources)
	}
}
