package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/seolcu/hostveil/internal/diff"
	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// ApplyFix applies one action of a finding's fix, marks the finding fixed and
// rescores. It then re-checks the domain, and rescores again if the finding is
// still reported. Every host mutation goes through applyFix or rollback.
func (e *Engine) ApplyFix(ctx context.Context, f model.Finding, actionIdx int) (model.FixOutcome, error) {
	e.applyMu.Lock()
	defer e.applyMu.Unlock()
	out, err := e.applyFix(ctx, f, actionIdx)
	if err != nil {
		return out, err
	}
	// Verify only on the single-fix path. A batch would re-run a checker once
	// per fix, and for compose each run inspects every container.
	out.Verified, out.VerifyNote = e.verifyFix(ctx, f)
	// The re-check found the artifact the fix wrote to be correct. Where the
	// host does not run from that artifact, that is all it has shown.
	if out.Verified == model.VerifyGone && out.Pending {
		out.Verified, out.VerifyNote = model.VerifyPending, out.TakesEffectOn
	}
	// Pending is only ever set by positive evidence. A checker that reports the
	// finding again has it, whatever the fix declared about itself.
	// VerifyUnavailable does not: charging for it would score fixes applied one
	// at a time below the same fixes applied with `fix --all`.
	if out.Verified == model.VerifyStillPresent && !out.Pending {
		out.Pending = true
		e.state.markFixed(f, true)
		out.NewScore = e.state.rescore()
	}
	out.VerifyMessage = out.Verified.Note(out.RestartHint)
	return out, nil
}

// applyFix is ApplyFix's body, with the caller holding applyMu. ApplyBatch calls
// it in a loop under one lock, because sync.Mutex is not reentrant.
func (e *Engine) applyFix(ctx context.Context, f model.Finding, actionIdx int) (model.FixOutcome, error) {
	fx, ok, err := e.buildFix(f)
	if err != nil {
		return model.FixOutcome{}, err
	}
	if !ok {
		return model.FixOutcome{}, fmt.Errorf("no fix available for %s", f.ID)
	}
	if actionIdx < 0 || actionIdx >= len(fx.Actions) {
		return model.FixOutcome{}, fmt.Errorf("there is no alternative %d for %s", actionIdx, f.ID)
	}
	action := fx.Actions[actionIdx]

	var outcome model.FixOutcome
	switch action.Kind {
	case fix.ActionEdit:
		outcome, err = e.applyEdit(ctx, f, fx, action)
	case fix.ActionExec:
		outcome, err = e.applyExec(ctx, f, fx, action)
	case fix.ActionMode:
		outcome, err = e.applyMode(f, fx, action)
	default:
		err = fmt.Errorf("action %d of %s has unknown kind %v", actionIdx, f.ID, action.Kind)
	}
	if err != nil {
		return model.FixOutcome{Success: false, Error: err.Error()}, err
	}

	// A fix that names what puts it in force has not changed what the host runs
	// yet, so the score must keep charging it. Reading that from the action
	// gives the same answer in a batch, which does not verify. When ApplyNow
	// succeeds the host already uses the new value.
	inForce := false
	if action.Kind == fix.ActionEdit && len(action.ApplyNow) > 0 {
		inForce = runEach(ctx, e.runner, action.ApplyNow) == nil
	}
	outcome.Pending = action.TakesEffectOn != "" && !inForce
	if outcome.Pending {
		outcome.TakesEffectOn = action.TakesEffectOn
		if len(action.Activate) > 0 {
			e.state.setActivation(f.Key(), action.Activate)
		}
	}

	e.state.markFixed(f, outcome.Pending)
	outcome.Success = true
	outcome.NewScore = e.state.rescore()
	return outcome, nil
}

// buildFix resolves the registered fix for a finding and checks it with
// fix.Validate. A fix whose shape contradicts its kind is an error, which makes
// classify demote the finding and keeps applyEdit from calling a nil Transform.
func (e *Engine) buildFix(f model.Finding) (built fix.Fix, ok bool, err error) {
	if e.fixes == nil {
		return fix.Fix{}, false, nil
	}
	// Covers Build and Validate, since a builder can return a half-built fix.
	// See crashError.
	defer func() {
		if r := recover(); r != nil {
			built, ok, err = fix.Fix{}, false, e.crashError("deciding what to change", f.ID, r)
		}
	}()
	fx, ok, err := e.fixes.Build(f)
	if !ok || err != nil {
		return fx, ok, err
	}
	if err := fix.Validate(fx); err != nil {
		return fix.Fix{}, true, err
	}
	return fx, true, nil
}

func (e *Engine) applyEdit(ctx context.Context, f model.Finding, fx fix.Fix, a fix.Action) (model.FixOutcome, error) {
	a.Path = editPath(a)
	orig, creating, err := readEditTarget(a)
	if err != nil {
		return model.FixOutcome{}, err
	}
	next, err := e.safeTransform(a, f.ID, orig)
	if err != nil {
		return model.FixOutcome{}, err
	}
	// The file already says what the fix would write, as when a pending fix is
	// applied again. A new checkpoint would offer a rollback that undoes
	// nothing, so the outcome names the one from the first time.
	if !creating && len(a.AfterWrite) == 0 && bytes.Equal(orig, next) {
		return model.FixOutcome{RestartHint: f.Service, CheckpointID: e.checkpointOf(f.Key())}, nil
	}
	d := diff.Unified(a.Path, string(orig), string(next))

	// Before the backup and the write: a file the service would refuse must not
	// touch the host.
	if err := e.runEditValidator(ctx, a, orig, next, creating); err != nil {
		return model.FixOutcome{}, err
	}

	cp := history.Checkpoint{
		ID:             history.NewID(f.ID),
		FindingID:      f.ID,
		FindingKey:     f.Key(),
		Label:          fx.Label,
		CreatedAt:      time.Now(),
		Diff:           d,
		RestartService: f.Service,
		// Recorded before the write, so that a later rollback can tell what
		// Hostveil wrote from what the operator edited since.
		AppliedSHA256: map[string]string{a.Path: history.SHA256Hex(next)},
		AfterRestore:  afterRestore(a),
		RestoreNow:    a.RestoreNow,
	}
	if a.SafeRoot != "" {
		cp.SafeRoots = map[string]string{a.Path: a.SafeRoot}
	}
	// A file that did not exist has nothing to back up, and restoring an empty
	// file is not the same as removing it.
	save := func() (history.Checkpoint, error) {
		// An irreversible edit is recorded without files, which lists it as not
		// reversible.
		if a.Irreversible {
			cp.Commands = a.AfterWrite
			cp.AfterRestore = nil
			return e.store.Save(cp, nil)
		}
		if creating {
			return e.store.SaveCreations(cp, []string{a.Path})
		}
		return e.store.Save(cp, map[string][]byte{a.Path: orig})
	}
	saved, err := save()
	if err != nil {
		return model.FixOutcome{}, fmt.Errorf("backup failed, so the fix was not applied: %w", err)
	}

	mode := os.FileMode(0o644)
	var (
		fi      os.FileInfo
		statErr error
	)
	switch {
	case a.SafeRoot != "":
		fi, statErr = platform.StatBeneath(a.SafeRoot, a.Path)
	case a.NoFollow:
		fi, statErr = os.Lstat(a.Path)
	default:
		fi, statErr = os.Stat(a.Path)
	}
	if statErr == nil {
		mode = fi.Mode().Perm()
	}
	// WriteFileAtomic stages its temp file beside the target, and a new file's
	// directory may not exist: /etc/systemd/system/<unit>.d/ is created by the
	// first override of that unit. Rollback leaves the directory, which may hold
	// somebody else's drop-in by then.
	if creating {
		// 0755, so that the operator can read the drop-in with `systemctl cat`.
		// It holds nothing secret.
		//nolint:gosec // G301: a config directory under /etc, readable
		if err := os.MkdirAll(filepath.Dir(a.Path), 0o755); err != nil {
			return model.FixOutcome{}, e.discardAfter(saved.ID, fmt.Errorf("creating the directory for %s: %w", a.Path, err))
		}
	}
	write := func() error {
		if a.SafeRoot != "" {
			return platform.WriteFileAtomicBeneath(a.SafeRoot, a.Path, next, mode, orig, creating)
		}
		if creating {
			if _, err := os.Lstat(a.Path); err == nil {
				return fmt.Errorf("%s appeared after it was scanned; re-scan before fixing", a.Path)
			} else if !os.IsNotExist(err) {
				return err
			}
		} else {
			current, err := platform.ReadFileBounded(a.Path, int64(len(orig)))
			if err != nil || !bytes.Equal(current, orig) {
				return fmt.Errorf("%s changed after it was scanned; re-scan before fixing", a.Path)
			}
		}
		return platform.WriteFileAtomic(a.Path, next, mode)
	}
	if err := write(); err != nil {
		// The directory sync comes after the rename, so its failure leaves the
		// new file in place, and the checkpoint is then the only way back.
		if !bytes.Equal(orig, next) && holds(a, next) {
			if a.Irreversible {
				return model.FixOutcome{}, fmt.Errorf("%w; %s was already changed", err, a.Path)
			}
			return model.FixOutcome{}, fmt.Errorf("%w; %s was already changed; undo it with `hostveil rollback %s`", err, a.Path, saved.ID)
		}
		// An edit is one atomic rename, so nothing landed. Left behind, the
		// checkpoint would list a fix that never happened and weaken the
		// external-edit check for this path (see history.Store.Discard).
		return model.FixOutcome{}, e.discardAfter(saved.ID, err)
	}

	if err := e.runAfterWrite(ctx, a); err != nil {
		if a.Irreversible {
			// The file and the record stay (see fix.Action.Irreversible), and the
			// operator is told what already ran and what is left.
			var stop *stoppedAt
			left := a.AfterWrite
			ran := "none"
			if errors.As(err, &stop) {
				left = a.AfterWrite[stop.index:]
				if stop.index > 0 {
					ran = commandList(a.AfterWrite[:stop.index])
				}
			}
			return model.FixOutcome{}, fmt.Errorf("%w; %s was written and is still in place, and is recorded in `hostveil history`. "+
				"Commands that ran: %s. Run the rest by hand: %s", err, a.Path, ran, commandList(left))
		}
		return model.FixOutcome{}, e.undoAfterFailedFollowUp(ctx, a, saved.ID, err)
	}

	out := model.FixOutcome{Diff: d, RestartHint: f.Service}
	if saved.Reversible() {
		out.CheckpointID = saved.ID
	}
	return out, nil
}

// checkpointOf returns the newest checkpoint that can still undo the finding's
// fix, or "" when there is none.
func (e *Engine) checkpointOf(key string) string {
	cps, _ := e.store.List()
	for _, cp := range cps {
		if cp.FindingKey == key && cp.Reversible() && !cp.RolledBack() {
			return cp.ID
		}
	}
	return ""
}

// holds reports whether the file an edit targets has exactly these contents.
func holds(a fix.Action, want []byte) bool {
	var got []byte
	var err error
	if a.SafeRoot != "" {
		got, err = platform.ReadFileBeneath(a.SafeRoot, a.Path, int64(len(want)))
	} else {
		got, err = platform.ReadFileBounded(a.Path, int64(len(want)))
	}
	return err == nil && bytes.Equal(got, want)
}

// discardAfter discards the checkpoint of a fix that changed nothing, and
// returns the fix's error, extended when the discard failed too.
func (e *Engine) discardAfter(id string, cause error) error {
	if err := e.store.Discard(id); err != nil {
		return fmt.Errorf("%w; the unused backup %s could not be deleted either: %v", cause, id, err)
	}
	return cause
}

// runAfterWrite runs an edit's follow-up commands, stopping at the first that
// fails.
func (e *Engine) runAfterWrite(ctx context.Context, a fix.Action) error {
	runCtx := ctx
	if a.Timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, a.Timeout)
		defer cancel()
	}
	return runEach(runCtx, e.runner, a.AfterWrite)
}

// serviceCommandTimeout bounds each runEach command whose caller set no deadline.
// platform.DefaultTimeout is shorter than the 90 seconds systemd gives a unit to
// stop or start, and killing `docker compose up` between stop and start leaves the
// service down.
const serviceCommandTimeout = 5 * time.Minute

// runEach runs commands in order, stopping at the first that fails.
//
// Every unit a command starts has its failed state cleared first. systemd limits
// how often a unit may start (docker.service allows three a minute) and refuses
// the next start past that, which would leave Docker down when a fix is undone.
func runEach(ctx context.Context, r platform.CommandRunner, cmds [][]string) error {
	resetFailedUnits(ctx, r, cmds)
	for i, cmd := range cmds {
		if len(cmd) == 0 {
			continue
		}
		if err := runService(ctx, r, cmd); err != nil {
			return &stoppedAt{index: i, err: fmt.Errorf("command %v failed: %w", cmd, err)}
		}
	}
	return nil
}

func runService(ctx context.Context, r platform.CommandRunner, cmd []string) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, serviceCommandTimeout)
		defer cancel()
	}
	_, err := r.Run(ctx, cmd[0], cmd[1:]...)
	return err
}

// stoppedAt is a runEach failure that remembers which command it stopped at.
type stoppedAt struct {
	index int
	err   error
}

func (s *stoppedAt) Error() string { return s.err.Error() }
func (s *stoppedAt) Unwrap() error { return s.err }

// undoAfterFailedFollowUp handles an edit that landed and whose follow-up
// commands failed. The likeliest reason is a daemon refusing the new file, so
// the original goes back and the commands run again. The checkpoint is then
// discarded, because its change is no longer on the host.
func (e *Engine) undoAfterFailedFollowUp(ctx context.Context, a fix.Action, id string, cause error) error {
	if _, err := e.store.Rollback(id); err != nil {
		return fmt.Errorf("%w; restoring the original %s failed too (%v). "+
			"Its backup is kept, so try `hostveil rollback %s`", cause, a.Path, err, id)
	}
	// A cancelled request must not leave the service down under the restored file.
	if err := e.runAfterWrite(context.WithoutCancel(ctx), a); err != nil {
		_ = e.store.Discard(id)
		return fmt.Errorf("%w; the original %s was restored, but the commands failed with it as well "+
			"(%v), so the service may be down", cause, a.Path, err)
	}
	if err := e.store.Discard(id); err != nil {
		return fmt.Errorf("%w; the original %s was restored and the service restarted with it, "+
			"but the unused backup %s could not be deleted: %v", cause, a.Path, id, err)
	}
	return fmt.Errorf("%w; nothing changed: the original %s was restored and the service restarted with it", cause, a.Path)
}

// runEditValidator checks, before the write, that the service accepts the bytes
// an edit produced.
//
// The validator runs on the original first, and is trusted to reject the new
// content only if it accepts that. `sshd -t` needs the host keys, so on a host
// where it cannot read them it fails on every config.
func (e *Engine) runEditValidator(ctx context.Context, a fix.Action, orig, next []byte, creating bool) error {
	if len(a.VerifyCmd) == 0 {
		return nil
	}
	if _, err := e.runner.LookPath(a.VerifyCmd[0]); err != nil {
		return nil // no validator on this host; cannot verify is not invalid
	}

	dir, err := os.MkdirTemp("", "hostveil-verify-")
	if err != nil {
		return nil // cannot stage the check; do not block the fix on it
	}
	defer func() { _ = os.RemoveAll(dir) }()

	run := func(name string, data []byte) error {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			return err
		}
		argv := make([]string, len(a.VerifyCmd))
		for i, arg := range a.VerifyCmd {
			if arg == fix.VerifyPathToken {
				arg = p
			}
			argv[i] = arg
		}
		_, err := e.runner.Run(ctx, argv[0], argv[1:]...)
		return err
	}

	before := orig
	if creating && len(before) == 0 && strings.EqualFold(filepath.Ext(a.Path), ".json") {
		before = []byte("{}")
	}
	if err := run("before", before); err != nil {
		// A cancelled run says nothing about the original either, and going on
		// would write the edit unchecked.
		if ctx.Err() != nil {
			return fmt.Errorf("nothing was changed, because the check with %s was interrupted: %w", a.VerifyCmd[0], ctx.Err())
		}
		// It rejects the file already in service, so it says nothing about
		// this edit.
		return nil
	}
	if err := run("after", next); err != nil {
		return fmt.Errorf("nothing was changed, because %s rejects the file this fix would write: %w", a.VerifyCmd[0], err)
	}
	return nil
}

// applyMode tightens permission bits, following applyEdit's order: record what
// undoes it, then touch the host. The checkpoint stores modes without contents,
// which would put a copy of files like /etc/shadow on disk.
func (e *Engine) applyMode(f model.Finding, fx fix.Fix, a fix.Action) (model.FixOutcome, error) {
	changes, err := planModes(a)
	if err != nil {
		return model.FixOutcome{}, err
	}
	if len(changes) == 0 {
		return model.FixOutcome{}, fmt.Errorf("permissions on %v are already as strict as required", a.Paths)
	}

	summary := modeTable(changes)

	prior := make(map[string]os.FileMode, len(changes))
	owners := map[string]history.Owner{}
	for _, c := range changes {
		prior[c.path] = c.from
		if c.owner {
			owners[c.path] = history.Owner{UID: c.uid, GID: c.gid}
		}
	}
	cp := history.Checkpoint{
		ID:         history.NewID(f.ID),
		FindingID:  f.ID,
		FindingKey: f.Key(),
		Label:      fx.Label,
		CreatedAt:  time.Now(),
		Diff:       summary,
	}
	if a.SafeRoot != "" {
		cp.SafeRoots = make(map[string]string, len(changes))
		for _, c := range changes {
			cp.SafeRoots[c.path] = a.SafeRoot
		}
	}
	saved, err := e.store.SaveModesAndOwners(cp, prior, owners)
	if err != nil {
		return model.FixOutcome{}, fmt.Errorf("backup failed, so the fix was not applied: %w", err)
	}

	changedCount := 0
	for _, c := range changes {
		// planModes checked the type, but the file can be swapped for a symlink
		// since then, and os.Chmod would follow it.
		var opErr error
		changedThis := false
		if c.from != c.to {
			if a.SafeRoot != "" {
				opErr = platform.ChmodBeneath(a.SafeRoot, c.path, c.to)
			} else {
				opErr = platform.ChmodNoFollow(c.path, c.to)
			}
			if opErr == nil {
				changedThis = true
			}
		}
		if opErr == nil && c.owner {
			opErr = platform.ChownNoFollowPath(c.path, c.toUID, -1)
			if opErr == nil {
				changedThis = true
			}
		}
		if changedThis {
			changedCount++
		}
		if opErr != nil {
			if changedCount == 0 {
				return model.FixOutcome{}, e.discardAfter(saved.ID, opErr)
			}
			// The checkpoint covers every path in the plan, so the ones that did
			// change can still be rolled back.
			return model.FixOutcome{}, fmt.Errorf(
				"%w; %d of %d paths were already changed; undo them with `hostveil rollback %s`",
				opErr, changedCount, len(changes), saved.ID)
		}
	}
	return model.FixOutcome{Diff: summary, CheckpointID: saved.ID}, nil
}

// applyExec runs an exec action's commands in order, stopping at the first
// failure.
//
// What ran is recorded even when a later command fails, because it changed the
// host and whoever repairs it by hand needs to know. Exec actions back up no
// files, so the record cannot be rolled back.
func (e *Engine) applyExec(ctx context.Context, f model.Finding, fx fix.Fix, a fix.Action) (model.FixOutcome, error) {
	runCtx := ctx
	if a.Timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, a.Timeout)
		defer cancel()
	}
	var ran [][]string
	var runErr error
	for _, cmd := range a.Commands {
		if len(cmd) == 0 {
			continue
		}
		if _, err := e.runner.Run(runCtx, cmd[0], cmd[1:]...); err != nil {
			runErr = fmt.Errorf("command %v failed: %w", cmd, err)
			break
		}
		ran = append(ran, cmd)
	}

	cp := history.Checkpoint{
		ID:         history.NewID(f.ID),
		FindingID:  f.ID,
		FindingKey: f.Key(),
		Label:      fx.Label,
		CreatedAt:  time.Now(),
		Commands:   ran,
	}
	if runErr != nil {
		if len(ran) == 0 {
			// Nothing ran, so there is no change to record.
			return model.FixOutcome{}, runErr
		}
		cp.Label = fx.Label + " (partially applied)"
		if _, err := e.store.Save(cp, nil); err != nil {
			return model.FixOutcome{}, fmt.Errorf("%w (the commands that did run could not be recorded: %v)", runErr, err)
		}
		return model.FixOutcome{}, fmt.Errorf("%w; %d of %d commands had already run and are recorded in `hostveil history`",
			runErr, len(ran), countCommands(a.Commands))
	}

	if _, err := e.store.Save(cp, nil); err != nil {
		return model.FixOutcome{}, fmt.Errorf("every command ran, but the change could not be recorded in `hostveil history`: %w", err)
	}
	return model.FixOutcome{}, nil
}

func countCommands(cmds [][]string) int {
	n := 0
	for _, c := range cmds {
		if len(c) > 0 {
			n++
		}
	}
	return n
}

// afterRestore is what a rollback of a runs to put the restored file in force:
// its own AfterRestore where it declares one, otherwise AfterWrite.
func afterRestore(a fix.Action) [][]string {
	if a.AfterRestore != nil {
		return a.AfterRestore
	}
	return a.AfterWrite
}

// resetFailedUnits clears the failed state and the start-limit counter of every
// unit a set of commands starts or restarts. Errors are ignored: there may be
// nothing to clear, and the command that follows reports anything real.
func resetFailedUnits(ctx context.Context, r platform.CommandRunner, cmds [][]string) {
	for _, cmd := range cmds {
		if len(cmd) < 3 || cmd[0] != "systemctl" {
			continue
		}
		switch cmd[1] {
		case "restart", "start", "reload", "try-reload-or-restart", "reload-or-restart", "try-restart":
			_, _ = r.Run(ctx, "systemctl", append([]string{"reset-failed"}, cmd[2:]...)...)
		}
	}
}

// commandList renders commands the way an operator would type them.
func commandList(cmds [][]string) string {
	parts := make([]string, 0, len(cmds))
	for _, c := range cmds {
		parts = append(parts, "`"+strings.Join(c, " ")+"`")
	}
	return strings.Join(parts, ", then ")
}
