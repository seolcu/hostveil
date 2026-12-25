package history

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// After a partial restore some files already hold their backup. Trying again
// once the cause is gone must finish the rest without a force.
func TestAPartialRestoreCanBeRetried(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes through a read-only directory")
	}
	dir := t.TempDir()
	s := NewStore(filepath.Join(dir, "store"))
	badDir := filepath.Join(dir, "bad")
	if err := os.Mkdir(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	a, b := filepath.Join(dir, "a.conf"), filepath.Join(badDir, "b.conf")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte("after\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sum := SHA256Hex([]byte("after\n"))
	saved, err := s.Save(Checkpoint{
		ID: NewID("ssh.rootlogin"), FindingID: "ssh.rootlogin",
		AppliedSHA256: map[string]string{a: sum, b: sum},
	}, map[string][]byte{a: []byte("before\n"), b: []byte("before\n")})
	if err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(badDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(badDir, 0o755) })
	_, err = s.Rollback(saved.ID)
	var partial *PartialRestoreError
	if !errors.As(err, &partial) {
		t.Fatalf("first rollback err = %v, want a partial restore", err)
	}

	if err := os.Chmod(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cp, err := s.Rollback(saved.ID)
	if err != nil {
		t.Fatalf("the retry was refused: %v", err)
	}
	if !cp.RolledBack() {
		t.Error("the finished rollback was not recorded")
	}
	for _, p := range []string{a, b} {
		if got, _ := os.ReadFile(p); string(got) != "before\n" {
			t.Errorf("%s = %q, want the backup", p, got)
		}
	}
}
