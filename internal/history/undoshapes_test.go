package history

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Undoing a mode-only fix writes no bytes, and undoing a fix that created a
// file deletes that file.

func creationStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	return NewStore(dir), dir
}

func newCheckpoint(id, path, appliedSum string) Checkpoint {
	cp := Checkpoint{
		ID:        id,
		FindingID: "sysctl.example",
		Label:     "write a drop-in",
		CreatedAt: time.Now(),
	}
	if appliedSum != "" {
		cp.AppliedSHA256 = map[string]string{path: appliedSum}
	}
	return cp
}

func TestSaveCreationsRecordsAnAbsenceRatherThanAnEmptyBackup(t *testing.T) {
	s, _ := creationStore(t)
	target := filepath.Join(t.TempDir(), "60-hostveil.conf")
	content := []byte("net.ipv4.conf.all.rp_filter = 1\n")
	if err := os.WriteFile(target, content, 0o644); err != nil {
		t.Fatal(err)
	}

	cp, err := s.SaveCreations(newCheckpoint(NewID("sysctl.example"), target, SHA256Hex(content)), []string{target})
	if err != nil {
		t.Fatal(err)
	}
	if !cp.Reversible() {
		t.Error("a creation checkpoint is not reversible, so the fix reads as unrecoverable " +
			"when deleting one file is all it takes")
	}
	if len(cp.Files) != 1 {
		t.Fatalf("checkpoint records %d files, want 1", len(cp.Files))
	}
	f := cp.Files[0]
	if !f.Created {
		t.Error("the entry is not marked Created, so rollback would try to write bytes back " +
			"and restoring an empty file is not restoring an absence")
	}
	if f.Blob != "" {
		t.Errorf("a creation checkpoint stored a blob (%q); there was nothing to back up", f.Blob)
	}
}

func TestRollingBackACreationDeletesTheFile(t *testing.T) {
	s, _ := creationStore(t)
	target := filepath.Join(t.TempDir(), "20auto-upgrades")
	content := []byte(`APT::Periodic::Unattended-Upgrade "1";` + "\n")
	if err := os.WriteFile(target, content, 0o644); err != nil {
		t.Fatal(err)
	}
	cp, err := s.SaveCreations(newCheckpoint(NewID("updates.disabled"), target, SHA256Hex(content)), []string{target})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rollback(cp.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("the created file is still there after rollback (stat err: %v)", err)
	}
}

// An operator who deleted the drop-in by hand should still get success.
func TestRollingBackACreationThatIsAlreadyGoneSucceeds(t *testing.T) {
	s, _ := creationStore(t)
	target := filepath.Join(t.TempDir(), "gone.conf")
	if err := os.WriteFile(target, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cp, err := s.SaveCreations(newCheckpoint(NewID("sysctl.example"), target, SHA256Hex([]byte("x\n"))), []string{target})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rollback(cp.ID); err != nil {
		t.Errorf("rollback of an already-absent creation failed: %v", err)
	}
}

// The undo here is a delete with no backup, so it depends on SaveCreations
// preserving AppliedSHA256.
func TestRollingBackACreationDeclinesWhenTheOperatorHasEditedIt(t *testing.T) {
	s, _ := creationStore(t)
	target := filepath.Join(t.TempDir(), "60-hostveil.conf")
	written := []byte("net.ipv4.conf.all.rp_filter = 1\n")
	if err := os.WriteFile(target, written, 0o644); err != nil {
		t.Fatal(err)
	}
	cp, err := s.SaveCreations(newCheckpoint(NewID("sysctl.example"), target, SHA256Hex(written)), []string{target})
	if err != nil {
		t.Fatal(err)
	}

	edited := append(written, []byte("kernel.dmesg_restrict = 1  # mine\n")...)
	if err := os.WriteFile(target, edited, 0o644); err != nil {
		t.Fatal(err)
	}

	_, err = s.Rollback(cp.ID)
	if err == nil {
		t.Fatal("rollback deleted a file the operator had edited since the fix ran")
	}
	var ee *ExternalEditError
	if !errors.As(err, &ee) {
		t.Errorf("rollback failed with %v, want an ExternalEditError so a UI can tell a "+
			"declined rollback from a broken one", err)
	}
	got, readErr := os.ReadFile(target)
	if readErr != nil {
		t.Fatalf("the file is gone after a refusal: %v", readErr)
	}
	if string(got) != string(edited) {
		t.Error("the operator's edit did not survive the refusal")
	}

	if _, err := s.RollbackForce(cp.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Error("RollbackForce left the created file in place")
	}
}

func TestSaveModesRestoresThePriorModeAndTouchesNoBytes(t *testing.T) {
	s, _ := creationStore(t)
	target := filepath.Join(t.TempDir(), "shadow")
	content := []byte("root:!:20000:0:99999:7:::\n")
	if err := os.WriteFile(target, content, 0o644); err != nil {
		t.Fatal(err)
	}

	cp, err := s.SaveModes(Checkpoint{
		ID:        NewID("fileperms.shadow"),
		FindingID: "fileperms.shadow",
		Label:     "tighten /etc/shadow",
		CreatedAt: time.Now(),
	}, map[string]os.FileMode{target: 0o644})
	if err != nil {
		t.Fatal(err)
	}
	if !cp.Reversible() {
		t.Error("a mode checkpoint is not reversible, so tightening permissions would read " +
			"as something that cannot be undone")
	}
	if len(cp.Files) != 1 || cp.Files[0].Blob != "" {
		t.Fatalf("mode checkpoint files = %+v; it must name the path and store no blob", cp.Files)
	}
	if cp.Files[0].Mode != 0o644 {
		t.Errorf("recorded mode is %v, want the mode the file had before the fix", cp.Files[0].Mode)
	}

	// A mode fix has no copy of the contents, so rollback must not write any.
	if err := os.Chmod(target, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rollback(cp.ID); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Errorf("mode after rollback is %v, want 0644", fi.Mode().Perm())
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(content) {
		t.Error("rolling back a mode change rewrote the file's contents")
	}
}

// A later process reads the checkpoint from disk. A Created flag lost on the
// way would turn a delete into a write.
func TestUndoShapesSurviveTheMetadataRoundTrip(t *testing.T) {
	s, dir := creationStore(t)
	created := filepath.Join(t.TempDir(), "created.conf")
	moded := filepath.Join(t.TempDir(), "moded.conf")
	for _, p := range []string{created, moded} {
		if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.SaveCreations(newCheckpoint(NewID("a.created"), created, SHA256Hex([]byte("x\n"))), []string{created}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveModes(Checkpoint{ID: NewID("a.moded"), FindingID: "a.moded", CreatedAt: time.Now()},
		map[string]os.FileMode{moded: 0o640}); err != nil {
		t.Fatal(err)
	}

	list, err := NewStore(dir).List()
	if err != nil {
		t.Fatal(err)
	}
	var sawCreated, sawMode bool
	for _, cp := range list {
		for _, f := range cp.Files {
			switch f.Path {
			case created:
				sawCreated = f.Created
				if f.Blob != "" {
					t.Error("a creation entry came back with a blob")
				}
			case moded:
				sawMode = f.Mode == 0o640
			}
		}
	}
	if !sawCreated {
		t.Error("the Created flag did not survive being written and read back, so a later " +
			"rollback would try to write bytes back instead of deleting the file")
	}
	if !sawMode {
		t.Error("the recorded mode did not survive the round trip")
	}
}

// A disk can fill between the pre-flight checks and the write. The operator
// then has to know which files were restored.
func TestAPartialRestoreNamesBothHalves(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes through a read-only directory")
	}
	dir := t.TempDir()
	s := NewStore(dir)

	// The second file's directory becomes unwritable before the rollback, so the
	// first restores and the second cannot.
	okDir, badDir := filepath.Join(dir, "ok"), filepath.Join(dir, "bad")
	for _, d := range []string{okDir, badDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	a, b := filepath.Join(okDir, "a.conf"), filepath.Join(badDir, "b.conf")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte("before\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cp := Checkpoint{ID: NewID("ssh.rootlogin"), FindingID: "ssh.rootlogin", Label: "two files"}
	saved, err := s.Save(cp, map[string][]byte{a: []byte("before\n"), b: []byte("before\n")})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte("after\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(badDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(badDir, 0o755) })

	_, err = s.Rollback(saved.ID)
	var partial *PartialRestoreError
	if !errors.As(err, &partial) {
		t.Fatalf("rollback err = %v, want a partial-restore error naming both halves", err)
	}
	if len(partial.Restored) != 1 || partial.Restored[0] != a {
		t.Errorf("restored = %v, want just %s", partial.Restored, a)
	}
	if len(partial.Failed) != 1 || partial.Failed[0] != b {
		t.Errorf("failed = %v, want just %s", partial.Failed, b)
	}
	if got, _ := os.ReadFile(a); string(got) != "before\n" {
		t.Errorf("the restorable file was not restored: %q", got)
	}
}

// The operator deleted the file, so there is no mode left to restore.
func TestRestoringTheModeOfADeletedFileIsNotAFailure(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	target := filepath.Join(dir, "gone.conf")
	if err := os.WriteFile(target, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	saved, err := s.SaveModes(Checkpoint{ID: NewID("fileperms.shadow"), FindingID: "fileperms.shadow",
		Label: "tighten"}, map[string]os.FileMode{target: 0o644})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rollback(saved.ID); err != nil {
		t.Errorf("rollback of a mode-only entry whose file is gone: %v", err)
	}
}
