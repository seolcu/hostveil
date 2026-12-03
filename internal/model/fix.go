package model

import (
	"fmt"
	"strings"
	"time"
)

// FixPreview is the side-effect-free preview of a finding's fix: what each
// available action would change, computed without touching any live file
// or running any command.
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
	// Benefit is copied from fix.Action.Benefit: what this action gets the
	// operator, rendered beside Warning in every UI's preview screen so the
	// payoff and the risk are read together.
	Benefit string `json:"benefit,omitempty"`
	Warning string `json:"warning,omitempty"`
	// CheckFirst is fix.Action.CheckFirst: one thing to confirm before
	// applying. The dashboard asks the operator to tick it off first.
	CheckFirst string `json:"check_first,omitempty"`
	// TakesEffectOn is fix.Action.TakesEffectOn: what has to happen before
	// the change reaches the host. Empty means it is in force once written.
	TakesEffectOn string `json:"takes_effect_on,omitempty"`
	Type          string `json:"type"` // "edit" | "exec"
	Path          string `json:"path,omitempty"`
	Diff          string `json:"diff,omitempty"`
	// Commands is what an exec action runs, or for an edit, what runs after
	// the write to put it in force (fix.Action.AfterWrite).
	Commands [][]string `json:"commands,omitempty"`
	// Irreversible is fix.Action.Irreversible: an edit that is recorded but
	// cannot be rolled back. Every UI that tells an operator a file edit can
	// be undone must not say so about this one.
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

	// Verified is what re-running the finding's own domain found, and
	// VerifyNote carries the reason when it could not be established.
	// Applying a fix marks the finding Fixed either way; these say whether
	// anything confirmed it.
	Verified FixVerification `json:"verified"`
	// VerifyMessage is the sentence every interface shows, rendered once by
	// the engine from Verified and RestartHint. The three outcome summaries
	// already phrase the same fields three different ways; this distinction
	// is subtle enough that three attempts at it would mean three different
	// claims.
	VerifyMessage string `json:"verify_message,omitempty"`
	// VerifyNote is the checker's own reason when the re-check could not
	// run; shown under the message.
	VerifyNote string `json:"verify_note,omitempty"`

	// Pending reports that the fix is written and not in force, so the score
	// in NewScore has not moved for it. See Finding.Pending.
	Pending bool `json:"pending,omitempty"`
	// TakesEffectOn is what has to happen for a pending fix to reach the
	// host, copied from the action that declared it. Empty when Pending is
	// false.
	//
	// It is on the outcome because the batch path had no way to say it at
	// all: only ApplyFix re-checks, so `fix --all` wrote fourteen compose
	// files and never once named the `docker compose up -d` that would put
	// any of them in force.
	TakesEffectOn string `json:"takes_effect_on,omitempty"`
}

// BatchOutcome is the result of applying every eligible Auto fix at once.
type BatchOutcome struct {
	Applied []string          `json:"applied"` // finding IDs fixed
	Skipped []string          `json:"skipped"` // needed a choice or had no auto fix
	Failed  map[string]string `json:"failed"`  // finding ID -> error
	// Interrupted reports that the batch stopped early because the run was
	// cancelled, so Skipped holds findings no one decided against; they were
	// simply never reached. A UI must say so: the checkpoints for whatever
	// did land are on disk, and an operator who thinks the batch completed
	// has no reason to go looking for them.
	Interrupted bool `json:"interrupted,omitempty"`
	// Pending names the applied fixes that are written and not in force, so
	// they are a subset of Applied and not a fourth outcome; the arithmetic
	// the Interrupted clause below does over Applied+Skipped+Failed is
	// untouched.
	//
	// It exists because without it this change trades a dishonest number for
	// an inexplicable one. Every compose fix is Auto and every one takes
	// effect only at a recreate, so `fix --all` on a container host now
	// reports what it applied beside a score that has not moved, and the
	// operator is owed the sentence saying which fixes are waiting and on
	// what.
	Pending  []string       `json:"pending,omitempty"`
	NewScore ScoreBreakdown `json:"new_score"`
	// Message is the sentence every interface shows, rendered once by the
	// engine from the fields above. It exists for the reason
	// FixOutcome.VerifyMessage does, and the reason turned out to apply
	// here with more force: four surfaces phrased this outcome themselves
	// and each dropped something different. The dashboard's batch path
	// never mentioned Interrupted at all, so a batch cut short read exactly
	// like one that completed (the outcome the flag was added to prevent)
	// and its fix-all path reported neither skipped nor failed, so a fix
	// that errored was invisible.
	Message string `json:"message"`
}

// Summary renders the outcome as one sentence.
//
// It stops before saying where to look. "press h" and
// "hostveil history" are directions to a place only one interface has, and
// an interface appends its own; what may not vary is the claim about what
// happened.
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
	// Said after the score, because it is the explanation for it. A batch of
	// compose fixes leaves the number where it found it, and "applied 14, new
	// score 61/100" with 61 unchanged reads as a tool that did nothing unless
	// this sentence follows it.
	if n := len(o.Pending); n > 0 {
		fmt.Fprintf(&b, " %d of them are written and not in force yet, so the score does not count them.", n)
	}
	// Every finding handed to a batch lands in exactly one of the three, so
	// their sum is what was asked for, which is what makes "8 of 11" sayable
	// without the caller passing the total back in.
	if o.Interrupted {
		fmt.Fprintf(&b, " Interrupted; %d of %d were never attempted.",
			len(o.Skipped), len(o.Applied)+len(o.Skipped)+len(o.Failed))
	}
	return b.String()
}

// RollbackOutcome is the result of rolling back a checkpoint. Unfixed and
// NewScore let a long-lived UI refresh its list and gauge straight from the
// response, exactly as NewScore does after an apply.
type RollbackOutcome struct {
	CheckpointID  string   `json:"checkpoint_id"`
	RestoredFiles []string `json:"restored_files"`
	// FailedFiles is set only when a restore wrote some of a checkpoint's
	// files and could not write the others; a disk that filled, a path that
	// vanished between the pre-flight check and the write.
	//
	// It is on the outcome as well as in the error because that state
	// is the one an operator most needs described: rollback keeps no backup
	// of its own, so there is nothing to retry from and nothing to undo, and
	// the only useful thing left is to say which files are which.
	FailedFiles    []string       `json:"failed_files,omitempty"`
	RestartService string         `json:"restart_service,omitempty"`
	Unfixed        []string       `json:"unfixed,omitempty"` // findings no longer marked fixed
	NewScore       ScoreBreakdown `json:"new_score"`
}

// Checkpoint is a UI-facing view of an applied fix's restore point. It is
// the value type the engine hands to CLI, TUI, and web, so no UI has to
// import internal/history to render the applied-fix log or offer rollback.
// Files carries only the restored paths; the backup blobs behind them are
// the history package's business and must not reach a client.
//
// Reversible is a field so it survives JSON: the web
// UI needs it to decide whether to offer a rollback button, and deriving
// the rule browser-side would put fix logic back in a UI.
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

// FixVerification is what a re-check of the finding's own domain found
// after a fix was applied.
//
// It exists because "Hostveil wrote the file" and "the finding is gone" are
// different claims, and until now only the first was ever established:
// markFixed set Fixed the moment an apply returned, and the score moved on
// that. That is the same gap Action.VerifyCmd closes before a write: this
// closes the one after it.
//
// It does not change whether the finding is marked Fixed. A
// persisted sysctl drop-in is correct and complete and the running kernel
// still reports the old value until the next boot, so a checker that still
// sees the finding is not evidence the fix failed. Reporting the two facts
// separately is accurate; collapsing them would either call that fix broken
// or call an unverified one confirmed.
type FixVerification int

const (
	// VerifyNotRun means no re-check was attempted: the batch path, which
	// would otherwise re-run a checker once per fix.
	VerifyNotRun FixVerification = iota
	// VerifyGone means the domain was re-checked and no longer reports it.
	VerifyGone
	// VerifyStillPresent means the domain was re-checked and still reports
	// it. Not necessarily a failure: the change may need a restart or a
	// reboot to take effect.
	VerifyStillPresent
	// VerifyUnavailable means the re-check could not run or could not cover
	// its ground. "Could not look" is not "still broken", and it is not
	// "fixed" either.
	VerifyUnavailable
	// VerifyPending means the domain was re-checked, no longer reports the
	// finding, and the host has not changed yet.
	//
	// It is the case VerifyGone was silently covering, and it covered it in
	// the dangerous direction. A compose checker reads the project file; the
	// compose fix edits it; so the re-check finds nothing and the operator is
	// told "the finding is gone" while the container that is running
	// still publishes the port on every interface. The score moves, the
	// confirmation is positive, and nothing anywhere says the change is not
	// in force.
	//
	// A fix declares this by setting Action.TakesEffectOn, naming what has to
	// happen. Where that is set, "the artifact is correct" is all a re-check
	// of that artifact can establish, and this says exactly that much.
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

// Note is the one sentence every interface shows for this result.
//
// It lives here because the three outcome summaries (the CLI's
// printOutcome, the TUI's applySummary, and the dashboard's flash) already
// phrase the same fields three different ways, and this one carries a
// distinction subtle enough that three attempts at it would produce three
// different meanings.
//
// "Still present" is not phrased as a failure. The commonest
// case is a change that is correct and not yet in force: a sysctl drop-in
// applies at the next boot, and sshd serves from the config it already
// loaded until it restarts.
func (v FixVerification) Note(restartHint string) string {
	switch v {
	case VerifyGone:
		return "Re-checked: the finding is gone."
	case VerifyPending:
		if restartHint != "" {
			return "Re-checked: the file is correct. The change reaches the host when '" +
				restartHint + "' is recreated, until then nothing running has changed."
		}
		return "Re-checked: the file is correct, and the change does not reach the host until what reads it is restarted."
	case VerifyStillPresent:
		if restartHint != "" {
			return "Re-checked: the finding is still reported; the change may not take effect until '" +
				restartHint + "' restarts."
		}
		return "Re-checked: the finding is still reported; the change may not take effect until a restart or reboot."
	case VerifyUnavailable:
		return "Could not re-check this domain, so the fix is unconfirmed."
	default:
		return ""
	}
}

// MarshalJSON emits the name, so a consumer of
// --json is not left mapping ordinals the way the dashboard once had to.
func (v FixVerification) MarshalJSON() ([]byte, error) {
	return []byte(`"` + v.String() + `"`), nil
}
