// Package check defines the Checker interface and the registry that runs every
// domain's checker concurrently.
package check

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"

	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// Checker performs read-only detection for one domain. Implementations
// must never mutate host state.
type Checker interface {
	// Source is the domain this checker owns; also the finding-ID prefix.
	Source() model.Source
	// Available reports whether the checker can run here. A missing
	// dependency is (false, reason), which marks the domain Skipped.
	Available(ctx context.Context, env platform.Env) (ok bool, reason string)
	// Check runs detection. "Nothing found" is (nil, nil). Findings that
	// cover only part of the domain are returned with a *PartialError; any
	// other error means the domain failed.
	Check(ctx context.Context, env platform.Env) ([]model.Finding, error)
}

// PartialError is returned by a Checker that produced usable findings but could
// not cover everything it should have. It maps to model.ScanDegraded, which is
// still scored, so a checker that covered nothing must return an ordinary error
// instead: this would give it a perfect axis.
type PartialError struct {
	Reason  string // shown in every UI
	Covered int    // units examined
	Total   int    // units that should have been examined
}

// Error appends the coverage fraction only when Covered < Total. A gap that
// cannot be counted leaves the two equal, and "covered 1 of 1" would contradict
// the reason.
func (e *PartialError) Error() string {
	if e.Covered < e.Total {
		return fmt.Sprintf("%s (covered %d of %d)", e.Reason, e.Covered, e.Total)
	}
	return e.Reason
}

// Registry holds the set of checkers to run.
type Registry struct {
	checkers []Checker
}

// NewRegistry builds a registry from the given checkers, in scan order.
func NewRegistry(checkers ...Checker) *Registry {
	return &Registry{checkers: checkers}
}

// Checkers returns the registered checkers.
func (r *Registry) Checkers() []Checker { return r.checkers }

// Result bundles one checker's outcome for the orchestrator.
type Result struct {
	Source   model.Source
	State    model.ScanState
	Reason   string
	Findings []model.Finding
	// Stack is set only when the checker panicked. Reason stays short because
	// every UI renders it.
	Stack string
}

// Run executes every checker concurrently. A checker that errors or panics does
// not stop the others. Progress goes to events, which may be nil.
func (r *Registry) Run(ctx context.Context, env platform.Env, events chan<- model.ScanEvent) []Result {
	results := make([]Result, len(r.checkers))
	var wg sync.WaitGroup
	for i, c := range r.checkers {
		wg.Add(1)
		go func(i int, c Checker) {
			defer wg.Done()
			results[i] = runOne(ctx, c, env, events)
		}(i, c)
	}
	wg.Wait()
	return results
}

func runOne(ctx context.Context, c Checker, env platform.Env, events chan<- model.ScanEvent) (res Result) {
	src := c.Source()
	res = Result{Source: src, State: model.ScanRunning}
	emit(events, model.ScanEvent{Source: src, State: model.ScanRunning})

	// debug.Stack has to be called inside the recover to show the frames that
	// panicked.
	defer func() {
		if r := recover(); r != nil {
			res = Result{
				Source: src, State: model.ScanError, Reason: fmt.Sprintf("panic: %v", r),
				Stack: string(debug.Stack()),
			}
			emit(events, model.ScanEvent{Source: src, State: model.ScanError, Reason: res.Reason})
		}
	}()

	if ok, reason := c.Available(ctx, env); !ok {
		res = Result{Source: src, State: model.ScanSkipped, Reason: reason}
		emit(events, model.ScanEvent{Source: src, State: model.ScanSkipped, Reason: reason})
		return res
	}

	findings, err := c.Check(ctx, env)
	// Checked before the plain error, because a PartialError carries findings.
	var partial *PartialError
	if errors.As(err, &partial) {
		res = Result{Source: src, State: model.ScanDegraded, Reason: partial.Error(), Findings: findings}
		emit(events, model.ScanEvent{Source: src, State: model.ScanDegraded, Reason: res.Reason})
		return res
	}
	if err != nil {
		res = Result{Source: src, State: model.ScanError, Reason: err.Error(), Findings: findings}
		emit(events, model.ScanEvent{Source: src, State: model.ScanError, Reason: err.Error()})
		return res
	}

	res = Result{Source: src, State: model.ScanDone, Findings: findings}
	emit(events, model.ScanEvent{Source: src, State: model.ScanDone})
	return res
}

func emit(events chan<- model.ScanEvent, ev model.ScanEvent) {
	if events == nil {
		return
	}
	select {
	case events <- ev:
	default: // never block a scan on a slow/absent consumer
	}
}
