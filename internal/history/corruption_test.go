package history

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// savedCheckpoint applies one file's worth of backup and returns the store,
// the live path, and the checkpoint.
func savedCheckpoint(t *testing.T) (*Store, string, Checkpoint) {
	t.Helper()
	s := NewStore(t.TempDir())

	path := filepath.Join(t.TempDir(), "sshd_config")
	const original = "PermitRootLogin yes\nPasswordAuthentication yes\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	const applied = "PermitRootLogin no\nPasswordAuthentication yes\n"
	cp, err := s.Save(Checkpoint{
		ID: NewID("ssh.rootlogin"), FindingID: "ssh.rootlogin", Label: "Disable root login",
		CreatedAt: time.Now(), AppliedSHA256: map[string]string{path: SHA256Hex([]byte(applied))},
	}, map[string][]byte{path: []byte(original)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(applied), 0o600); err != nil {
		t.Fatal(err)
	}
	return s, path, cp
}

func blobPath(t *testing.T, s *Store, cp Checkpoint) string {
	t.Helper()
	if len(cp.Files) != 1 || cp.Files[0].Blob == "" {
		t.Fatalf("expected one backed-up file with a blob, got %+v", cp.Files)
	}
	return filepath.Join(s.checkpointsDir(), cp.ID, "files", cp.Files[0].Blob)
}

// A crash or delayed allocation can truncate a blob. Restoring it would leave
// the host with an empty sshd_config.
func TestRollbackRefusesATruncatedBackup(t *testing.T) {
	s, path, cp := savedCheckpoint(t)
	live, _ := os.ReadFile(path)

	if err := os.WriteFile(blobPath(t, s, cp), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := s.Rollback(cp.ID)
	if err == nil {
		t.Fatal("rollback restored a zero-length backup over a live file")
	}
	if !strings.Contains(err.Error(), "damaged") {
		t.Errorf("the error should say the backup is damaged: %v", err)
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(live) {
		t.Errorf("the live file was modified by a refused rollback:\n%s", after)
	}
}

// A size check would miss corruption that preserves the length.
func TestRollbackRefusesASilentlyCorruptedBackup(t *testing.T) {
	s, path, cp := savedCheckpoint(t)
	live, _ := os.ReadFile(path)

	bp := blobPath(t, s, cp)
	orig, err := os.ReadFile(bp)
	if err != nil {
		t.Fatal(err)
	}
	scrambled := append([]byte(nil), orig...)
	scrambled[0] ^= 0xff
	if err := os.WriteFile(bp, scrambled, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := s.Rollback(cp.ID); err == nil {
		t.Fatal("rollback restored a corrupted backup of the same length")
	}
	if after, _ := os.ReadFile(path); string(after) != string(live) {
		t.Error("the live file was modified by a refused rollback")
	}
}

// --force discards the operator's later edits. It must not restore a damaged
// backup.
func TestForceDoesNotOverrideADamagedBackup(t *testing.T) {
	s, path, cp := savedCheckpoint(t)
	live, _ := os.ReadFile(path)

	if err := os.WriteFile(blobPath(t, s, cp), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RollbackForce(cp.ID); err == nil {
		t.Fatal("--force restored a damaged backup")
	}
	if after, _ := os.ReadFile(path); string(after) != string(live) {
		t.Error("the live file was modified by a refused forced rollback")
	}
}

// Refusing a checkpoint that predates BlobSHA256 would break rollback for
// everyone upgrading.
func TestBackupsWithoutAHashStillRestore(t *testing.T) {
	s, path, cp := savedCheckpoint(t)

	cp.Files[0].BlobSHA256 = ""
	meta, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.checkpointsDir(), cp.ID, "meta.json"), meta, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := s.Rollback(cp.ID); err != nil {
		t.Fatalf("a pre-upgrade checkpoint must still roll back: %v", err)
	}
	if after, _ := os.ReadFile(path); !strings.Contains(string(after), "PermitRootLogin yes") {
		t.Errorf("the original was not restored:\n%s", after)
	}
}

// A checkpoint that vanished from the list would hide that a fix was applied.
func TestUnreadableCheckpointIsReportedNotHidden(t *testing.T) {
	s, _, good := savedCheckpoint(t)

	broken := filepath.Join(s.checkpointsDir(), "20260101-000000.000-deadbeef-deadbeef")
	if err := os.MkdirAll(broken, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(broken, "meta.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	cps, err := s.List()
	if err == nil {
		t.Fatal("an unreadable checkpoint must be reported")
	}
	if !IsDamaged(err) {
		t.Errorf("the error should be a DamagedError, got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "20260101-000000.000-deadbeef-deadbeef") {
		t.Errorf("the warning should name the unreadable checkpoint: %v", err)
	}
	if len(cps) != 1 || cps[0].ID != good.ID {
		t.Errorf("the readable checkpoint should still be listed, got %+v", cps)
	}
}

func TestGetRejectsCheckpointAndBlobPathTraversal(t *testing.T) {
	s, _, cp := savedCheckpoint(t)
	for _, id := range []string{"../outside", "a/b", ""} {
		if _, err := s.Get(id); err == nil {
			t.Errorf("Get accepted checkpoint id %q", id)
		}
	}

	cp.Files[0].Blob = "../outside"
	data, err := json.Marshal(cp)
	if err != nil {
		t.Fatal(err)
	}
	meta := filepath.Join(s.checkpointsDir(), cp.ID, "meta.json")
	if err := os.WriteFile(meta, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(cp.ID); err == nil {
		t.Fatal("Get accepted a blob path outside the checkpoint")
	}
}

// Without a recorded hash the checks above never run on real data.
func TestSaveRecordsTheBackupHash(t *testing.T) {
	s, _, cp := savedCheckpoint(t)
	if cp.Files[0].BlobSHA256 == "" {
		t.Fatal("Save did not record the backup's hash")
	}
	data, err := os.ReadFile(blobPath(t, s, cp))
	if err != nil {
		t.Fatal(err)
	}
	if SHA256Hex(data) != cp.Files[0].BlobSHA256 {
		t.Error("the recorded hash does not match the blob on disk")
	}
}

// A directory without meta.json is a Save that never finished. The backup
// precedes the write, so nothing was lost and there is no damage to report.
func TestAnInterruptedSaveIsNotDamagedHistory(t *testing.T) {
	store, _, good := savedCheckpoint(t)

	partial := filepath.Join(store.checkpointsDir(), "20260101-000000.000-deadbeef-cafe", "files")
	if err := os.MkdirAll(partial, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(partial, "blob"), []byte("before\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cps, err := store.List()
	if err != nil {
		t.Errorf("an unfinished Save is not damage to report: %v", err)
	}
	if len(cps) != 1 || cps[0].ID != good.ID {
		t.Errorf("the readable checkpoint should be the only one listed, got %d: %+v", len(cps), cps)
	}
}

// A failed Save must not leave a directory for List to skip.
func TestAFailedSaveLeavesNoDirectoryBehind(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission bits do not bind root")
	}
	store := NewStore(t.TempDir())
	id := NewID("compose.ds018")

	// A files/ directory the blob write cannot use: MkdirAll succeeds because it
	// exists, and WriteFileAtomic fails inside it, as on a full disk.
	files := filepath.Join(store.checkpointsDir(), id, "files")
	if err := os.MkdirAll(files, 0o700); err != nil {
		t.Fatal(err)
	}
	// Only the leaf is unwritable, or MkdirAll would fail before Save runs.
	if err := os.Chmod(files, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(files, 0o700) })

	if _, err := store.Save(Checkpoint{ID: id, FindingID: "compose.ds018"},
		map[string][]byte{"/etc/ssh/sshd_config": []byte("x")}); err == nil {
		t.Fatal("the blob write should have failed")
	}
	if _, err := os.Stat(filepath.Join(store.checkpointsDir(), id)); !os.IsNotExist(err) {
		t.Errorf("a failed Save left its directory behind: %v", err)
	}
	if _, err := store.List(); err != nil {
		t.Errorf("and List then had something to complain about: %v", err)
	}
}

// A later Save that fails must not take a finished checkpoint in the same
// directory with it.
func TestCleanupLeavesAFinishedCheckpointAlone(t *testing.T) {
	store, _, cp := savedCheckpoint(t)
	dir := filepath.Join(store.checkpointsDir(), cp.ID)

	discardUnfinished(dir, cp.ID)
	if _, err := store.Get(cp.ID); err != nil {
		t.Errorf("the finished checkpoint was removed: %v", err)
	}

	// With an empty ID, dir would be the parent of every backup on the host.
	discardUnfinished(store.checkpointsDir(), "")
	if _, err := store.Get(cp.ID); err != nil {
		t.Errorf("an empty ID wiped the whole store: %v", err)
	}
}
