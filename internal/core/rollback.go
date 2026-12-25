package core

import (
	"context"
	"errors"
	"fmt"

	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
)

// Rollback restores a checkpoint's files, then un-marks the finding it fixed and
// rescores, so that the report of a long-lived TUI or web session stays correct.
func (e *Engine) Rollback(id string) (model.RollbackOutcome, error) {
	return e.rollback(id, false)
}

// IsExternalEdit reports whether a rollback was declined because the file changed
// after the fix wrote it. Such a rollback did not fail, and the user can choose
// to force it. UIs may not import internal/history, so they ask here.
func IsExternalEdit(err error) bool {
	var e *history.ExternalEditError
	return errors.As(err, &e)
}

// RollbackForce restores a checkpoint even when a file changed after the fix
// wrote it. Those changes are lost for good, so a UI must have said what is being
// discarded.
func (e *Engine) RollbackForce(id string) (model.RollbackOutcome, error) {
	return e.rollback(id, true)
}

func (e *Engine) rollback(id string, force bool) (model.RollbackOutcome, error) {
	// Same lock as apply, so that a rollback and a fix of one path cannot
	// interleave.
	e.applyMu.Lock()
	defer e.applyMu.Unlock()

	restore := e.store.Rollback
	if force {
		restore = e.store.RollbackForce
	}
	cp, err := restore(id)
	// A partial restore is the one failure that still changed the host, so the
	// outcome lists which files moved. Every other failure happens before the
	// first write.
	var partial *history.PartialRestoreError
	if errors.As(err, &partial) {
		return model.RollbackOutcome{
			CheckpointID:   cp.ID,
			RestartService: cp.RestartService,
			RestoredFiles:  partial.Restored,
			FailedFiles:    partial.Failed,
		}, err
	}
	if err != nil {
		return model.RollbackOutcome{}, err
	}
	out := model.RollbackOutcome{CheckpointID: cp.ID, RestartService: cp.RestartService}
	for _, bf := range cp.Files {
		out.RestoredFiles = append(out.RestoredFiles, bf.Path)
	}
	out.Unfixed = e.state.unmarkFixed(cp)
	for _, later := range e.undoneWith(cp) {
		out.Unfixed = append(out.Unfixed, e.state.unmarkFixed(later)...)
	}
	out.NewScore = e.state.rescore()
	// The restored file needs the restart that put the edited one in force. A
	// failure is only reported, because there is nothing further back to
	// restore.
	if err := runEach(context.Background(), e.runner, cp.AfterRestore); err != nil {
		return out, fmt.Errorf("the files were restored, but the restart that makes them take effect failed: %w", err)
	}
	// Best effort: see history.Checkpoint.RestoreNow.
	_ = runEach(context.Background(), e.runner, cp.RestoreNow)
	return out, nil
}

// undoneWith returns the later checkpoints whose changes a rollback of cp has
// taken back as well. A rollback restores whole files, so an edit made on top of
// cp's goes with it, and its finding stands again.
func (e *Engine) undoneWith(cp history.Checkpoint) []history.Checkpoint {
	contents, modes := map[string]bool{}, map[string]bool{}
	for _, bf := range cp.Files {
		modes[bf.Path] = true
		contents[bf.Path] = bf.Blob != "" || bf.Created
	}
	// A damaged record cannot name its finding, so the readable ones are all
	// there is to go by.
	cps, _ := e.store.List()
	var out []history.Checkpoint
	for _, later := range cps {
		if later.ID == cp.ID || later.RolledBack() || !later.CreatedAt.After(cp.CreatedAt) {
			continue
		}
		for _, bf := range later.Files {
			// Restoring a mode leaves a later edit of the contents in place.
			modeOnly := bf.Blob == "" && !bf.Created
			if contents[bf.Path] || (modeOnly && modes[bf.Path]) {
				out = append(out, later)
				break
			}
		}
	}
	return out
}
