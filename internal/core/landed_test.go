package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/model"
)

// A directory that can be written and not read lets the rename through and fails
// the sync after it. The file has changed, so its backup must stay.
func TestAnEditThatLandedBeforeItsErrorKeepsTheBackup(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any directory")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "app.conf")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e, f := oneActionEngine(t, &restartRunner{}, model.SourceDockerd, model.RemediationReview, path, "new\n", func(*fix.Action) {})
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	if _, err := e.ApplyFix(context.Background(), f, 0); err == nil {
		t.Fatal("the failed sync was not reported")
	}
	if got, _ := os.ReadFile(path); string(got) != "new\n" {
		t.Fatalf("file = %q; this test needs the write to land", got)
	}
	cps, err := e.ListCheckpoints()
	if err != nil {
		t.Fatal(err)
	}
	if len(cps) != 1 {
		t.Fatalf("%d checkpoints, want the backup of the changed file", len(cps))
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Rollback(cps[0].ID); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "old\n" {
		t.Errorf("after rollback file = %q, want the original", got)
	}
}
