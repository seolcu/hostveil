package core

import (
	"context"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// verifyFix re-runs the finding's own domain and reports whether it is still
// there.
//
// It cannot use ScanWith, which takes the applyMu that ApplyFix holds and would
// replace the report with one domain's findings. It uses the uncached runner,
// because a cached answer describes the host before the fix.
func (e *Engine) verifyFix(ctx context.Context, f model.Finding) (model.FixVerification, string) {
	if e.registry == nil {
		return model.VerifyNotRun, ""
	}
	var target check.Checker
	for _, c := range e.registry.Checkers() {
		if c.Source() == f.Source {
			target = c
		}
	}
	if target == nil {
		return model.VerifyUnavailable, "no checker is registered for this domain"
	}

	env := platform.Detect(ctx, e.runner)
	results := check.NewRegistry(target).Run(ctx, env, nil)
	if len(results) != 1 {
		return model.VerifyUnavailable, "the re-check did not run"
	}
	r := results[0]

	// A checker that was skipped, failed or covered only part of its ground has
	// not shown that the finding is gone. A degraded one did run, so this asks
	// Complete.
	if !r.State.Complete() {
		reason := r.Reason
		if reason == "" {
			reason = "the re-check could not cover this domain"
		}
		return model.VerifyUnavailable, reason
	}

	for _, got := range validFindings(r.Findings) {
		if got.Key() == f.Key() {
			return model.VerifyStillPresent, ""
		}
	}
	return model.VerifyGone, ""
}
