package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// restartRunner records every command and fails them all while failing is set.
type restartRunner struct {
	mu      sync.Mutex
	ran     []string
	failing bool
}

func (r *restartRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cmd := strings.Join(append([]string{name}, args...), " ")
	r.ran = append(r.ran, cmd)
	if r.failing {
		return nil, errors.New("Job for docker.service failed")
	}
	return nil, nil
}

func (r *restartRunner) LookPath(name string) (string, error) { return "/usr/bin/" + name, nil }

func (r *restartRunner) calls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.ran)
}

// oneActionEngine registers a fix with one edit action writing content to path.
// more sets the fields a test is about.
func oneActionEngine(t *testing.T, runner platform.CommandRunner, src model.Source, kind model.RemediationKind, path, content string, more func(*fix.Action)) (*Engine, model.Finding) {
	t.Helper()
	a := fix.Action{
		Label: "x", Benefit: "b", Kind: fix.ActionEdit, Path: path,
		Transform: func([]byte) ([]byte, error) { return []byte(content), nil },
	}
	if kind == model.RemediationReview {
		a.Warning = "w"
	}
	more(&a)
	id := src.String() + ".test"
	reg := fix.NewRegistry()
	reg.Register(id, func(model.Finding) (fix.Fix, error) {
		return fix.Fix{Label: "x", Kind: kind, Actions: []fix.Action{a}}, nil
	})
	return New(Config{Fixes: reg, Store: history.NewStore(t.TempDir()), Runner: runner}),
		model.NewFinding(id, "t", model.SeverityLow, src, kind)
}

// afterWriteEngine wires an edit of a daemon config that restarts the daemon.
func afterWriteEngine(t *testing.T, path string, runner platform.CommandRunner) (*Engine, model.Finding) {
	t.Helper()
	return oneActionEngine(t, runner, model.SourceDockerd, model.RemediationReview, path, "new\n", func(a *fix.Action) {
		a.AfterWrite = [][]string{{"systemctl", "restart", "docker"}}
	})
}

func TestAfterWriteRunsOnceTheEditIsWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.json")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &restartRunner{}
	e, f := afterWriteEngine(t, path, runner)

	out, err := e.ApplyFix(context.Background(), f, 0)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "new\n" {
		t.Errorf("file = %q, want the edit", got)
	}
	if !slices.Equal(runner.calls(), []string{"systemctl reset-failed docker", "systemctl restart docker"}) {
		t.Errorf("ran %v, want one restart after the write, its failed state cleared first", runner.calls())
	}

	if _, err := e.Rollback(out.CheckpointID); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "old\n" {
		t.Errorf("after rollback file = %q, want the original", got)
	}
	if n := len(runner.calls()); n != 4 {
		t.Errorf("ran %v; the rollback must restart under the restored file", runner.calls())
	}
}

// A daemon that refuses the new file would stay down with it. The original goes
// back, the restart runs again, and no checkpoint is left for the undone change.
func TestAFailedRestartPutsTheOriginalBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.json")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &restartRunner{failing: true}
	e, f := afterWriteEngine(t, path, runner)

	_, err := e.ApplyFix(context.Background(), f, 0)
	if err == nil {
		t.Fatal("a failed restart must fail the fix")
	}
	if got, _ := os.ReadFile(path); string(got) != "old\n" {
		t.Errorf("file = %q; the original must be restored when the restart fails", got)
	}
	restarts := 0
	for _, c := range runner.calls() {
		if c == "systemctl restart docker" {
			restarts++
		}
	}
	if restarts != 2 {
		t.Errorf("ran %v; the restart must be retried under the restored file", runner.calls())
	}
	if !strings.Contains(err.Error(), "may be down") {
		t.Errorf("both restarts failed, and the error must say the service may be down: %v", err)
	}
	cps, _ := e.ListCheckpoints()
	if len(cps) != 0 {
		t.Errorf("history holds %d checkpoints for a change that was undone", len(cps))
	}
}

// The operator must see the restart before approving the edit.
func TestThePreviewShowsWhatRunsAfterTheWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.json")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e, f := afterWriteEngine(t, path, &restartRunner{})
	p, err := e.PreviewFix(f)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Actions[0].Commands; len(got) != 1 || strings.Join(got[0], " ") != "systemctl restart docker" {
		t.Errorf("preview commands = %v", got)
	}
}

func TestARollbackRunsTheDeclaredAfterRestore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.json")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &restartRunner{}
	e, f := oneActionEngine(t, runner, model.SourceDockerd, model.RemediationReview, path, "new\n", func(a *fix.Action) {
		a.AfterWrite = [][]string{{"systemctl", "reload", "docker"}}
		a.AfterRestore = [][]string{{"systemctl", "restart", "docker"}}
	})
	out, err := e.ApplyFix(context.Background(), f, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Rollback(out.CheckpointID); err != nil {
		t.Fatal(err)
	}
	if got := runner.calls(); !slices.Equal(got, []string{"systemctl reset-failed docker", "systemctl reload docker", "systemctl reset-failed docker", "systemctl restart docker"}) {
		t.Errorf("ran %v, want the reload on apply and the restart on rollback", got)
	}
}

// A crash-looping daemon reaches systemd's start limit in seconds, and the retry
// under the restored file is then refused unless the failed state is cleared.
func TestTheRetryClearsSystemdsFailedState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.json")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &resetAwareRunner{}
	e, f := afterWriteEngine(t, path, runner)
	_, err := e.ApplyFix(context.Background(), f, 0)
	if err == nil || !strings.Contains(err.Error(), "nothing changed") {
		t.Fatalf("err = %v; with the start limit cleared the retry must succeed", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "old\n" {
		t.Errorf("file = %q, want the original", got)
	}
	if !slices.Contains(runner.ran, "systemctl reset-failed docker") {
		t.Errorf("ran %v; the retry did not clear the failed state first", runner.ran)
	}
}

// resetAwareRunner fails the first restart, then refuses every restart until
// reset-failed has run, as systemd's start limit does.
type resetAwareRunner struct {
	ran      []string
	failed   bool
	limitHit bool
}

func (r *resetAwareRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	cmd := strings.Join(append([]string{name}, args...), " ")
	r.ran = append(r.ran, cmd)
	switch {
	case cmd == "systemctl reset-failed docker":
		r.limitHit = false
	case cmd == "systemctl restart docker" && !r.failed:
		r.failed, r.limitHit = true, true
		return nil, errors.New("Job for docker.service failed")
	case cmd == "systemctl restart docker" && r.limitHit:
		return nil, errors.New("start request repeated too quickly")
	}
	return nil, nil
}

func (r *resetAwareRunner) LookPath(name string) (string, error) { return "/usr/bin/" + name, nil }

// cancellingRunner cancels the request during the first restart, as closing the
// dashboard's tab or pressing Ctrl+C does.
type cancellingRunner struct {
	restartRunner
	cancel context.CancelFunc
}

func (r *cancellingRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	_, _ = r.restartRunner.Run(ctx, name, args...)
	if args[0] == "restart" {
		r.cancel()
	}
	return nil, ctx.Err()
}

func TestACancelledRequestStillRestartsUnderTheRestoredFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.json")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e, f := afterWriteEngine(t, path, &cancellingRunner{cancel: cancel})
	if _, err := e.ApplyFix(ctx, f, 0); err == nil || !strings.Contains(err.Error(), "nothing changed") {
		t.Errorf("err = %v; the service must be restarted under the restored file", err)
	}
}

func irreversibleEngine(t *testing.T, path string, runner platform.CommandRunner) (*Engine, model.Finding) {
	t.Helper()
	return oneActionEngine(t, runner, model.SourceKube, model.RemediationReview, path, "secrets-encryption: true\n", func(a *fix.Action) {
		a.CreateIfMissing = true
		a.AfterWrite = [][]string{{"k3s", "secrets-encrypt", "enable"}, {"systemctl", "restart", "k3s"}, {"k3s", "secrets-encrypt", "rotate-keys"}}
		a.Irreversible = true
	})
}

func TestAnIrreversibleEditHasNoRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "99-hostveil.yaml")
	e, f := irreversibleEngine(t, path, &restartRunner{})
	out, err := e.ApplyFix(context.Background(), f, 0)
	if err != nil {
		t.Fatal(err)
	}
	cps, _ := e.ListCheckpoints()
	if len(cps) != 1 || cps[0].Reversible {
		t.Fatalf("checkpoints = %+v; want one record that is not reversible", cps)
	}
	if out.CheckpointID != "" {
		t.Errorf("the outcome offers rollback of %q", out.CheckpointID)
	}
	if _, err := e.Rollback(cps[0].ID); err == nil {
		t.Error("an irreversible edit was rolled back")
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the file must stay: %v", err)
	}
}

// A step that fails is reported where it stopped, and nothing is undone.
func TestAnIrreversibleEditIsNotUndoneWhenAStepFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "99-hostveil.yaml")
	runner := &restartRunner{failing: true}
	e, f := irreversibleEngine(t, path, runner)
	_, err := e.ApplyFix(context.Background(), f, 0)
	if err == nil {
		t.Fatal("a failed step must fail the fix")
	}
	if got, _ := os.ReadFile(path); string(got) != "secrets-encryption: true\n" {
		t.Errorf("file = %q; it must be kept as written", got)
	}
	// The very first step fails, so all three are left.
	for _, want := range []string{"was written and is still in place", "Commands that ran: none", "`k3s secrets-encrypt enable`, then", "rotate-keys"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not say %q: %v", want, err)
		}
	}
	cps, _ := e.ListCheckpoints()
	if len(cps) != 1 {
		t.Errorf("the change is on the host and must stay in history; checkpoints = %d", len(cps))
	}
}

// applyNowEngine registers one edit that is pending on a boot unless ApplyNow
// succeeds.
func applyNowEngine(t *testing.T, path string, runner *restartRunner) (*Engine, model.Finding) {
	t.Helper()
	return oneActionEngine(t, runner, model.SourceSysctl, model.RemediationAuto, path, "k = 1\n", func(a *fix.Action) {
		a.CreateIfMissing = true
		a.TakesEffectOn = "the next boot"
		a.ApplyNow = [][]string{{"sysctl", "-p", path}}
		a.RestoreNow = [][]string{{"sysctl", "-w", "k=0"}}
	})
}

func TestApplyNowPutsTheFixInForce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "60-test.conf")
	runner := &restartRunner{}
	e, f := applyNowEngine(t, path, runner)
	out, err := e.ApplyFix(context.Background(), f, 0)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if out.Pending || out.TakesEffectOn != "" {
		t.Errorf("pending=%v takesEffectOn=%q; a load that succeeded is in force", out.Pending, out.TakesEffectOn)
	}
	if !slices.Contains(runner.calls(), "sysctl -p "+path) {
		t.Errorf("ran %v, want the load", runner.calls())
	}
}

// A host can refuse the runtime write, such as one with a read-only /proc/sys.
// The file and its checkpoint stay, and the fix waits for the next boot.
func TestARefusedApplyNowKeepsTheEditPending(t *testing.T) {
	path := filepath.Join(t.TempDir(), "60-test.conf")
	runner := &restartRunner{failing: true}
	e, f := applyNowEngine(t, path, runner)
	out, err := e.ApplyFix(context.Background(), f, 0)
	if err != nil {
		t.Fatalf("a refused load must not fail the fix: %v", err)
	}
	if !out.Pending || out.TakesEffectOn != "the next boot" {
		t.Errorf("pending=%v takesEffectOn=%q; want pending on the next boot", out.Pending, out.TakesEffectOn)
	}
	if got, _ := os.ReadFile(path); string(got) != "k = 1\n" {
		t.Errorf("file = %q; the edit must stay", got)
	}
	if out.CheckpointID == "" {
		t.Error("the edit must keep its checkpoint")
	}
}

// On a host that refuses the runtime write, only the file was changed.
func TestARefusedRestoreNowDoesNotFailTheRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "60-test.conf")
	runner := &restartRunner{failing: true}
	e, f := applyNowEngine(t, path, runner)
	out, err := e.ApplyFix(context.Background(), f, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Rollback(out.CheckpointID); err != nil {
		t.Fatalf("a refused runtime restore must not fail the rollback: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the created file must be gone after the rollback, stat err = %v", err)
	}
}
