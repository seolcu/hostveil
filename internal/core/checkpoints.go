package core

import (
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
)

// ListCheckpoints returns saved restore points, newest first, as model values.
//
// When some metadata cannot be read, a non-nil error comes with the checkpoints
// that could be. IsIncompleteHistory tells that from a complete failure.
func (e *Engine) ListCheckpoints() ([]model.Checkpoint, error) {
	cps, err := e.store.List()
	if err != nil && !history.IsDamaged(err) {
		return nil, err
	}
	out := make([]model.Checkpoint, 0, len(cps))
	for _, cp := range cps {
		out = append(out, toModelCheckpoint(cp))
	}
	return out, err
}

// IsIncompleteHistory reports whether an error from ListCheckpoints means "some
// checkpoints are unreadable" while the list itself succeeded. UIs may not
// import internal/history, so they ask here.
func IsIncompleteHistory(err error) bool { return history.IsDamaged(err) }

func toModelCheckpoint(cp history.Checkpoint) model.Checkpoint {
	out := model.Checkpoint{
		ID:             cp.ID,
		FindingID:      cp.FindingID,
		Label:          cp.Label,
		CreatedAt:      cp.CreatedAt,
		Reversible:     cp.Reversible() && !cp.RolledBack(),
		Diff:           cp.Diff,
		RestartService: cp.RestartService,
		Commands:       cp.Commands,
		RolledBackAt:   cp.RolledBackAt,
	}
	for _, bf := range cp.Files {
		out.Files = append(out.Files, bf.Path)
	}
	return out
}
