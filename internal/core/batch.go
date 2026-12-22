package core

import (
	"context"

	"github.com/seolcu/hostveil/internal/model"
)

// ApplyBatch applies every Auto fix among the given findings and skips the rest.
// It is the shared implementation of "fix everything safe".
func (e *Engine) ApplyBatch(ctx context.Context, findings []model.Finding) model.BatchOutcome {
	return e.applyBatch(ctx, findings, false)
}

// ApplyBatchWithReviewed also applies the Review fixes, each through its first
// action, which every builder writes as the primary remediation. A Review fix
// can cut off access to the host or have several defensible answers, so the
// caller must have had the operator accept that.
func (e *Engine) ApplyBatchWithReviewed(ctx context.Context, findings []model.Finding) model.BatchOutcome {
	return e.applyBatch(ctx, findings, true)
}

func (e *Engine) applyBatch(ctx context.Context, findings []model.Finding, reviewed bool) model.BatchOutcome {
	e.applyMu.Lock()
	defer e.applyMu.Unlock()

	out := model.BatchOutcome{Failed: map[string]string{}}
	for _, f := range findings {
		// Stop only between fixes, because one that started must finish.
		// Interrupted tells the findings never reached from the skipped ones.
		if ctx.Err() != nil {
			out.Interrupted = true
			out.Skipped = append(out.Skipped, f.ID)
			continue
		}
		res, eligible, err := e.applyOneLocked(ctx, f, reviewed)
		if err != nil {
			key := f.ID
			if f.Service != "" {
				key = f.ID + " (" + f.Service + ")"
			}
			out.Failed[key] = err.Error()
			continue
		}
		if !eligible {
			out.Skipped = append(out.Skipped, f.ID)
			continue
		}
		out.Applied = append(out.Applied, f.ID)
		// A subset of Applied: what is left for these is the restart. The batch
		// does not re-check, so it comes from the action's TakesEffectOn.
		if res.Pending {
			out.Pending = append(out.Pending, f.ID)
		}
	}
	out.NewScore = e.state.rescore()
	// After the score, so every interface reports the outcome in the same words.
	out.Message = out.Summary()
	return out
}

// applyOneLocked is one iteration of applyBatch's loop, shared with ApplyOne. The
// caller must hold applyMu.
//
// eligible is false for a finding the batch would report as Skipped. err is
// non-nil only for one it would report as Failed.
func (e *Engine) applyOneLocked(ctx context.Context, f model.Finding, reviewed bool) (res model.FixOutcome, eligible bool, err error) {
	eligible = f.Remediation == model.RemediationAuto ||
		(reviewed && f.Remediation == model.RemediationReview)
	// Fixed, not !Active: a pending fix has already been applied, and applying
	// it again would write a checkpoint for a file that has not changed.
	if f.Fixed || !eligible {
		return model.FixOutcome{}, false, nil
	}
	fx, ok, err := e.buildFix(f)
	// A fix that exists and could not be built is a defect in Hostveil.
	// Reporting it as Skipped would read as "there is no fix for this".
	if err != nil {
		return model.FixOutcome{}, true, err
	}
	if !ok || len(fx.Actions) == 0 {
		return model.FixOutcome{}, false, nil
	}
	// Asked of the fix, because a caller's own finding may not have been
	// through classify.
	if fx.IndividualOnly {
		return model.FixOutcome{}, false, nil
	}
	// Taking one of several actions would be choosing for the operator, which
	// only a reviewed batch has permission to do.
	if !reviewed && len(fx.Actions) != 1 {
		return model.FixOutcome{}, false, nil
	}
	res, err = e.applyFix(ctx, f, 0)
	return res, true, err
}

// ApplyOne applies a single finding under the same eligibility rule as
// ApplyBatch, without ApplyFix's verify step. The web dashboard calls it per
// finding to show progress, where a re-check each time would inspect every
// container or run Trivy once per fix.
//
// eligible reports whether ApplyBatch would have acted on this finding. A caller
// counts it as skipped when eligible is false and err is nil.
func (e *Engine) ApplyOne(ctx context.Context, f model.Finding, reviewed bool) (outcome model.FixOutcome, eligible bool, err error) {
	e.applyMu.Lock()
	defer e.applyMu.Unlock()
	return e.applyOneLocked(ctx, f, reviewed)
}
