package core

import (
	"slices"
	"sync"

	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
)

// reportState is the engine's memory of the last scan: the report, whether one
// has run, and how it differed from the one before.
//
// Findings is a slice that markFixed changes under the lock, so a report handed
// out by value would share it with a reader outside the lock. snapshot is the
// only way out, and it copies.
type reportState struct {
	mu        sync.RWMutex
	current   model.Report
	hasRun    bool
	lastDelta model.Delta
	// activations holds, by Finding.Key, the commands that put an applied
	// and pending fix in force (fix.Action.Activate). A new scan starts a
	// new report and with it an empty map.
	activations map[string][][]string
}

// snapshot returns a copy of the current report and whether a scan has run.
func (s *reportState) snapshot() (model.Report, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r := s.current
	r.Findings = slices.Clone(s.current.Findings)
	return r, s.hasRun
}

// delta returns how the last scan differed from the one before it.
func (s *reportState) delta() model.Delta {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastDelta
}

// replace installs the result of a completed scan.
func (s *reportState) replace(r model.Report, d model.Delta) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.current = r
	s.activations = nil
	s.hasRun = true
	s.lastDelta = d
}

// markFixed marks the target finding fixed, and records whether the fix is in
// force yet (model.Finding.Pending). ApplyFix calls it a second time when the
// re-check still reports the finding, so it must not skip one already Fixed.
func (s *reportState) markFixed(target model.Finding, pending bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.current.Findings {
		f := &s.current.Findings[i]
		if f.Key() == target.Key() {
			f.Fixed = true
			// Never downgraded: a second call must not erase what the first one
			// established.
			f.Pending = f.Pending || pending
		}
	}
}

// unmarkFixed clears the Fixed flag on the finding a checkpoint fixed. It
// matches on the full key, or on the bare finding ID for checkpoints that
// predate FindingKey.
func (s *reportState) unmarkFixed(cp history.Checkpoint) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var unfixed []string
	for i := range s.current.Findings {
		f := &s.current.Findings[i]
		if !f.Fixed {
			continue
		}
		if cp.FindingKey != "" && f.Key() != cp.FindingKey {
			continue
		}
		if cp.FindingKey == "" && f.ID != cp.FindingID {
			continue
		}
		f.Fixed = false
		// Both flags, so that the finding counts as standing again. The score of
		// a pending fix does not move, since it was still being charged.
		f.Pending = false
		delete(s.activations, f.Key())
		unfixed = append(unfixed, f.ID)
	}
	return unfixed
}

// rescore recomputes the score from the findings as they now stand.
func (s *reportState) rescore() model.ScoreBreakdown {
	s.mu.Lock()
	defer s.mu.Unlock()
	states := make(map[model.Source]model.ScanState, len(s.current.Domains))
	for _, d := range s.current.Domains {
		states[d.Source] = d.State
	}
	s.current.Score = withoutUnaskedOptIn(model.ScoreReport(s.current.Findings, states), states)
	return s.current.Score
}

// setActivation records the commands that put a pending fix in force.
func (s *reportState) setActivation(key string, cmds [][]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activations == nil {
		s.activations = map[string][][]string{}
	}
	s.activations[key] = cmds
}

// activationPlan merges the recorded commands of every finding that is still
// fixed and pending, in report order.
func (s *reportState) activationPlan() (Activation, [][]string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var cmds [][]string
	var keys []string
	fixes := 0
	for _, f := range s.current.Findings {
		if !f.Fixed || !f.Pending {
			continue
		}
		recorded, ok := s.activations[f.Key()]
		if !ok {
			continue
		}
		fixes++
		for _, argv := range recorded {
			cmds = append(cmds, argv)
			keys = append(keys, f.Key())
		}
	}
	merged, byCommand, services := mergeActivations(cmds, keys)
	return Activation{Fixes: fixes, Services: services, Commands: merged}, byCommand
}

// markInForce clears Pending on the findings with these keys and returns how
// many it changed. The command that TakesEffectOn names has run for them.
func (s *reportState) markInForce(keys []string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
	}
	n := 0
	for i := range s.current.Findings {
		f := &s.current.Findings[i]
		if want[f.Key()] && f.Fixed && f.Pending {
			f.Pending = false
			delete(s.activations, f.Key())
			n++
		}
	}
	return n
}
