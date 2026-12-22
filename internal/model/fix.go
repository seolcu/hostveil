package model

import (
	"fmt"
	"strings"
	"time"
)

// FixPreview is what each action of a finding's fix would change, computed
// without touching a live file or running a command that changes anything.
type FixPreview struct {
	FindingID string          `json:"finding_id"`
	Label     string          `json:"label"`
	Kind      RemediationKind `json:"kind"`
	Actions   []ActionPreview `json:"actions"`
}

// ActionPreview describes one alternative of a fix.
type ActionPreview struct {
	Index int    `json:"index"`
	Label string `json:"label"`
	// Benefit is fix.Action.Benefit: what this action gets the operator.
	Benefit string `json:"benefit,omitempty"`
	Warning string `json:"warning,omitempty"`
	// CheckFirst is fix.Action.CheckFirst: one thing to confirm before
	// applying.
	CheckFirst string `json:"check_first,omitempty"`
	// TakesEffectOn is fix.Action.TakesEffectOn: what has to happen before
	// the change reaches the host. Empty means it is in force once written.
	TakesEffectOn string `json:"takes_effect_on,omitempty"`
	Type          string `json:"type"` // "edit" | "exec"
	Path          string `json:"path,omitempty"`
	Diff          string `json:"diff,omitempty"`
	// Commands is what an exec action runs or, for an edit, what runs after
	// the write to put it in force (fix.Action.AfterWrite).
	Commands [][]string `json:"commands,omitempty"`
	// Irreversible is fix.Action.Irreversible: no UI may say this action can
	// be rolled back.
	Irreversible bool `json:"irreversible,omitempty"`
}

// FixOutcome is the result of applying a fix action.
type FixOutcome struct {
	Success      bool           `json:"success"`
	Error        string         `json:"error,omitempty"`
	Diff         string         `json:"diff,omitempty"`
	CheckpointID string         `json:"checkpoint_id,omitempty"` // "" if nothing to roll back
	RestartHint  string         `json:"restart_hint,omitempty"`  // service the user may need to restart
	NewScore     ScoreBreakdown `json:"new_score"`

	// Verified is what re-running the finding's own domain found. The
	// finding is marked Fixed whatever it says.
	Verified FixVerification `json:"verified"`
	// VerifyMessage is the sentence every interface shows, rendered by the
	// engine from Verified and RestartHint.
	VerifyMessage string `json:"verify_message,omitempty"`
	// VerifyNote is the checker's reason when the re-check could not run.
	VerifyNote string `json:"verify_note,omitempty"`

	// Pending reports that the fix is written and not in force, so NewScore
	// does not count it. See Finding.Pending.
	Pending bool `json:"pending,omitempty"`
	// TakesEffectOn is what has to happen for a pending fix to reach the
	// host. Empty when Pending is false.
	TakesEffectOn string `json:"takes_effect_on,omitempty"`
}

// BatchOutcome is the result of applying every eligible Auto fix at once.
type BatchOutcome struct {
	Applied []string          `json:"applied"` // finding IDs fixed
	Skipped []string          `json:"skipped"` // needed a choice or had no auto fix
	Failed  map[string]string `json:"failed"`  // finding ID -> error
	// Interrupted reports that the run was cancelled before the batch
	// finished, so Skipped includes findings that were never reached.
	Interrupted bool `json:"interrupted,omitempty"`
	// Pending names the applied fixes that are written and not in force. It
	// is a subset of Applied, not a fourth outcome.
	Pending  []string       `json:"pending,omitempty"`
	NewScore ScoreBreakdown `json:"new_score"`
	// Message is Summary rendered by the engine, so every interface shows the
	// same sentence.
	Message string `json:"message"`
}

// Summary renders the outcome as one sentence. It does not say where to look
// for the history, because each interface has its own place for it.
func (o BatchOutcome) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Applied %d", len(o.Applied))
	if n := len(o.Skipped); n > 0 {
		fmt.Fprintf(&b, " · skipped %d", n)
	}
	if n := len(o.Failed); n > 0 {
		fmt.Fprintf(&b, " · failed %d", n)
	}
	if o.NewScore.Applicable {
		fmt.Fprintf(&b, ". New score: %d/100.", o.NewScore.Overall)
	} else {
		b.WriteString(". New score: N/A.")
	}
	// This follows the score because it explains it: a batch of compose fixes
	// leaves the number unchanged until the containers are recreated.
	if n := len(o.Pending); n > 0 {
		if n == 1 {
			b.WriteString(" 1 of them has not taken effect yet, so the score does not count it.")
		} else {
			fmt.Fprintf(&b, " %d of them have not taken effect yet, so the score does not count them.", n)
		}
	}
	// Every finding handed to a batch lands in exactly one of the three, so
	// their sum is what was asked for.
	if o.Interrupted {
		fmt.Fprintf(&b, " Interrupted: %d of %d were not attempted.",
			len(o.Skipped), len(o.Applied)+len(o.Skipped)+len(o.Failed))
	}
	return b.String()
}

// RollbackOutcome is the result of rolling back a checkpoint.
type RollbackOutcome struct {
	CheckpointID  string   `json:"checkpoint_id"`
	RestoredFiles []string `json:"restored_files"`
	// FailedFiles is set only when a restore wrote some of the files and not
	// the others. Rollback keeps no backup of its own, so the operator has to
	// be told which files are in which state.
	FailedFiles    []string       `json:"failed_files,omitempty"`
	RestartService string         `json:"restart_service,omitempty"`
	Unfixed        []string       `json:"unfixed,omitempty"` // findings no longer marked fixed
	NewScore       ScoreBreakdown `json:"new_score"`
}

// Checkpoint is the UI-facing view of an applied fix's restore point. It
// carries paths only; the backup blobs must not reach a client. Reversible is
// a field so the dashboard does not derive the rule in the browser.
type Checkpoint struct {
	ID             string     `json:"id"`
	FindingID      string     `json:"finding_id"`
	Label          string     `json:"label"`
	CreatedAt      time.Time  `json:"created_at"`
	Reversible     bool       `json:"reversible"`
	Files          []string   `json:"files,omitempty"`
	Diff           string     `json:"diff,omitempty"`
	RestartService string     `json:"restart_service,omitempty"`
	Commands       [][]string `json:"commands,omitempty"`
	// RolledBackAt is when this checkpoint was rolled back; zero if it was
	// not. A rolled-back checkpoint is not Reversible.
	RolledBackAt time.Time `json:"rolled_back_at,omitzero"`
}

// FixVerification is what a re-check of the finding's own domain found after a
// fix was applied. It is separate from Fixed because a correct fix can still
// be reported: a sysctl drop-in applies at the next boot.
type FixVerification int

const (
	// VerifyNotRun means no re-check was attempted, as in a batch.
	VerifyNotRun FixVerification = iota
	// VerifyGone means the domain was re-checked and no longer reports it.
	VerifyGone
	// VerifyStillPresent means the domain still reports it. The change may
	// only need a restart or a reboot.
	VerifyStillPresent
	// VerifyUnavailable means the re-check could not run or could not cover
	// its ground, which establishes nothing either way.
	VerifyUnavailable
	// VerifyPending means the domain no longer reports the finding and the
	// host has not changed yet. A compose checker reads the file the fix
	// edited, so a clean re-check says nothing about the running container.
	// A fix declares this with Action.TakesEffectOn.
	VerifyPending
)

// String returns the lowercase name used in JSON and in every UI.
func (v FixVerification) String() string {
	switch v {
	case VerifyGone:
		return "gone"
	case VerifyStillPresent:
		return "still-present"
	case VerifyUnavailable:
		return "unavailable"
	case VerifyPending:
		return "pending"
	default:
		return "not-run"
	}
}

// Note is the one sentence every interface shows for this result. Still
// present is not worded as a failure, because the usual cause is a correct
// change that is not in force yet.
func (v FixVerification) Note(restartHint string) string {
	switch v {
	case VerifyGone:
		return "Re-checked: the finding is gone."
	case VerifyPending:
		if restartHint != "" {
			return "Re-checked: the file is correct, but '" + restartHint + "' still runs with the old settings."
		}
		return "Re-checked: the file is correct. The change takes effect after the program that reads it restarts."
	case VerifyStillPresent:
		if restartHint != "" {
			return "Re-checked: the finding is still there. The change may take effect only after '" +
				restartHint + "' restarts."
		}
		return "Re-checked: the finding is still there. The change may take effect only after a restart or reboot."
	case VerifyUnavailable:
		return "Hostveil could not check this domain again, so it does not know whether the fix worked."
	default:
		return ""
	}
}

// MarshalJSON writes the name. See enum.go.
func (v FixVerification) MarshalJSON() ([]byte, error) {
	return []byte(`"` + v.String() + `"`), nil
}

// RestartNote tells the user which service has to pick up a changed file. A
// restarted container keeps the settings it was created with.
func RestartNote(service string) string {
	return "You may need to restart '" + service + "'. If it is a container, recreate it instead."
}
