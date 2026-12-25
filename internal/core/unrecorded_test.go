package core

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
)

// brokenStore is a store that cannot save, because its parent is a file.
func brokenStore(t *testing.T) *history.Store {
	t.Helper()
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return history.NewStore(filepath.Join(file, "store"))
}

// The commands changed the host, so the error must not read as if nothing ran.
func TestAnExecFixThatCannotBeRecordedSaysItRan(t *testing.T) {
	for name, tc := range map[string]struct {
		failAt int
		want   string
	}{
		"all ran":  {0, "every command ran"},
		"one ran":  {2, "commands that did run could not be recorded"},
		"none ran": {1, "unit not found"},
	} {
		t.Run(name, func(t *testing.T) {
			e := New(Config{Fixes: twoStepFix(), Store: brokenStore(t), Runner: &stepRunner{failAt: tc.failAt}})
			f := model.NewFinding("updates.testfix", "auto-updates off", model.SeverityMedium,
				model.SourceUpdates, model.RemediationReview)
			_, err := e.ApplyFix(context.Background(), f, 0)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// Without a backup there is no way back, so the edit must not happen.
func TestAnEditWithoutABackupIsNotWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.conf")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &restartRunner{}
	e, f := oneActionEngine(t, runner, model.SourceDockerd, model.RemediationReview, path, "new\n", func(a *fix.Action) {
		a.AfterWrite = [][]string{{"systemctl", "restart", "docker"}}
	})
	e.store = brokenStore(t)

	if _, err := e.ApplyFix(context.Background(), f, 0); err == nil {
		t.Fatal("the fix succeeded without a backup")
	}
	if got, _ := os.ReadFile(path); string(got) != "old\n" {
		t.Errorf("file = %q, want it untouched", got)
	}
	if calls := runner.calls(); len(calls) != 0 {
		t.Errorf("ran %v, want nothing", calls)
	}
}
