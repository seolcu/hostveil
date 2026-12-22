package history

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The timestamp resolves to a millisecond, so a batch that applies one finding
// to several services mints its IDs in a loop like this one.
func TestNewIDIsUniquePerCall(t *testing.T) {
	const n = 1000
	seen := make(map[string]bool, n)
	for i := 0; i < n; i++ {
		id := NewID("compose.ds018")
		if seen[id] {
			t.Fatalf("duplicate checkpoint ID after %d calls: %s", i, id)
		}
		seen[id] = true
	}
}

// Two checkpoints sharing a directory would replace the first backup with the
// already-modified file, and the original bytes would be lost.
func TestCollidingCheckpointsDoNotClobberBackups(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)

	path := filepath.Join(dir, "docker-compose.yml")
	orig := []byte("services:\n  cache:\n    image: redis\n")
	if err := os.WriteFile(path, orig, 0o600); err != nil {
		t.Fatal(err)
	}

	// Two fixes for the same finding ID against the same file, back to back.
	first, err := store.Save(Checkpoint{ID: NewID("compose.ds018"), FindingID: "compose.ds018"},
		map[string][]byte{path: orig})
	if err != nil {
		t.Fatal(err)
	}

	modified := []byte("services:\n  cache:\n    image: redis\n    read_only: true\n")
	if err := os.WriteFile(path, modified, 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := store.Save(Checkpoint{ID: NewID("compose.ds018"), FindingID: "compose.ds018"},
		map[string][]byte{path: modified})
	if err != nil {
		t.Fatal(err)
	}

	if first.ID == second.ID {
		t.Fatalf("both checkpoints got ID %s: the second clobbered the first", first.ID)
	}

	if _, err := store.Rollback(first.ID); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(orig) {
		t.Errorf("rollback restored the wrong bytes:\nwant:\n%s\ngot:\n%s", orig, got)
	}
}

func TestExecCheckpointIsNotReversible(t *testing.T) {
	store := NewStore(t.TempDir())
	cp, err := store.Save(Checkpoint{
		ID:        NewID("updates.disabled"),
		FindingID: "updates.disabled",
		Commands:  [][]string{{"systemctl", "enable", "unattended-upgrades"}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cp.Reversible() {
		t.Error("an exec checkpoint backs up no files and must not be reversible")
	}
	if _, err := store.Rollback(cp.ID); err == nil {
		t.Error("rolling back a non-reversible checkpoint should fail loudly")
	}
}

// A batch fix writes several checkpoints with one timestamp, and rows would
// otherwise move under the cursor between refreshes.
func TestListOrderIsDeterministicWithinAMillisecond(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)
	path := filepath.Join(dir, "docker-compose.yml")
	if err := os.WriteFile(path, []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	stamp := time.Now().UTC()
	for i := 0; i < 8; i++ {
		cp := Checkpoint{ID: NewID("compose.ds018"), FindingID: "compose.ds018", CreatedAt: stamp}
		if _, err := store.Save(cp, map[string][]byte{path: []byte("a\n")}); err != nil {
			t.Fatal(err)
		}
	}

	first, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 8 {
		t.Fatalf("want 8 checkpoints, got %d", len(first))
	}
	for i := 0; i < 20; i++ {
		again, err := store.List()
		if err != nil {
			t.Fatal(err)
		}
		for j := range first {
			if first[j].ID != again[j].ID {
				t.Fatalf("List order changed between calls at index %d: %s then %s",
					j, first[j].ID, again[j].ID)
			}
		}
	}
}

func TestListIsNewestFirst(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)
	path := filepath.Join(dir, "f.conf")
	if err := os.WriteFile(path, []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Save does not stamp CreatedAt. Without distinct times the ID tiebreak
	// would decide the order and this would pass on a reversed sort.
	base := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	want := []string{"newest", "middle", "oldest"}
	for i, id := range []string{"oldest", "middle", "newest"} {
		cp := Checkpoint{
			ID:        NewID(id),
			FindingID: id,
			CreatedAt: base.Add(time.Duration(i) * time.Hour),
		}
		if _, err := store.Save(cp, map[string][]byte{path: []byte("a\n")}); err != nil {
			t.Fatal(err)
		}
	}

	cps, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(cps) != 3 {
		t.Fatalf("want 3 checkpoints, got %d", len(cps))
	}
	for i, wantID := range want {
		if cps[i].FindingID != wantID {
			t.Errorf("position %d = %q, want %q; List must be newest first (got order %v)",
				i, cps[i].FindingID, wantID, findingIDs(cps))
		}
	}
	for i := 1; i < len(cps); i++ {
		if cps[i-1].CreatedAt.Before(cps[i].CreatedAt) {
			t.Errorf("checkpoint %d is older than %d; List must be newest first", i-1, i)
		}
	}
}

func findingIDs(cps []Checkpoint) []string {
	out := make([]string, len(cps))
	for i, c := range cps {
		out[i] = c.FindingID
	}
	return out
}

// Two scans in one millisecond must not share a filename: the delta would
// then be computed against the wrong baseline.
func TestScanIDsAreUniqueWithinAMillisecond(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		id := NewScanID()
		if seen[id] {
			t.Fatalf("NewScanID collided after %d calls: %q", i, id)
		}
		seen[id] = true
	}
}

// scanFiles sorts lexically and treats that order as chronological.
func TestScanIDsSortChronologically(t *testing.T) {
	first := NewScanID()
	time.Sleep(2 * time.Millisecond)
	second := NewScanID()
	if first >= second {
		t.Errorf("scan IDs must sort chronologically: %q should precede %q", first, second)
	}
}

func TestScanSnapshotsArePrunedToMaxScans(t *testing.T) {
	store := NewStore(t.TempDir())
	for i := 0; i < maxScans+15; i++ {
		if err := store.SaveReport(NewScanID(), []byte(`{"n":1}`)); err != nil {
			t.Fatal(err)
		}
	}
	names, err := scanFiles(store.scansDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != maxScans {
		t.Errorf("retained %d snapshots, want the %d cap", len(names), maxScans)
	}
	if _, ok, err := store.LastReport(); err != nil || !ok {
		t.Errorf("LastReport after pruning: ok=%v err=%v", ok, err)
	}
}

// Rollback writes no checkpoint of its own, so an overwritten hand edit cannot
// be recovered.
func TestRollbackRefusesToDiscardExternalEdits(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)
	path := filepath.Join(dir, "sshd_config")

	orig := []byte("PermitRootLogin yes\n")
	applied := []byte("PermitRootLogin no\n")
	if err := os.WriteFile(path, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	cp, err := store.Save(Checkpoint{
		ID:            NewID("ssh.rootlogin"),
		FindingID:     "ssh.rootlogin",
		AppliedSHA256: map[string]string{path: SHA256Hex(applied)},
	}, map[string][]byte{path: orig})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, applied, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := store.Rollback(cp.ID); err != nil {
		t.Fatalf("an unmodified file should roll back cleanly: %v", err)
	}

	// The fix is applied again, and the operator then edits the file.
	if err := os.WriteFile(path, applied, 0o600); err != nil {
		t.Fatal(err)
	}
	cp, err = store.Save(Checkpoint{
		ID:            NewID("ssh.rootlogin"),
		FindingID:     "ssh.rootlogin",
		AppliedSHA256: map[string]string{path: SHA256Hex(applied)},
	}, map[string][]byte{path: orig})
	if err != nil {
		t.Fatal(err)
	}
	edited := []byte("PermitRootLogin no\nAllowUsers alice\n")
	if err := os.WriteFile(path, edited, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = store.Rollback(cp.ID)
	var ext *ExternalEditError
	if !errors.As(err, &ext) {
		t.Fatalf("want ExternalEditError, got %v", err)
	}
	if ext.Path != path {
		t.Errorf("error names %q, want %q", ext.Path, path)
	}
	if got, _ := os.ReadFile(path); string(got) != string(edited) {
		t.Errorf("a refused rollback modified the file:\n%s", got)
	}

	if _, err := store.RollbackForce(cp.ID); err != nil {
		t.Fatalf("force: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != string(orig) {
		t.Errorf("force should restore the original:\nwant %q\ngot  %q", orig, got)
	}
}

// By the time the first checkpoint is rolled back, the file holds what the
// second Hostveil fix wrote.
func TestSequentialFixesToOneFileAreNotTampering(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)
	path := filepath.Join(dir, "docker-compose.yml")

	v0 := []byte("a\n")
	v1 := []byte("b\n")
	v2 := []byte("c\n")
	if err := os.WriteFile(path, v0, 0o600); err != nil {
		t.Fatal(err)
	}

	first, err := store.Save(Checkpoint{
		ID: NewID("compose.ds018"), FindingID: "compose.ds018",
		AppliedSHA256: map[string]string{path: SHA256Hex(v1)},
	}, map[string][]byte{path: v0})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Save(Checkpoint{
		ID: NewID("compose.dr002"), FindingID: "compose.dr002",
		AppliedSHA256: map[string]string{path: SHA256Hex(v2)},
	}, map[string][]byte{path: v1}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, v2, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := store.Rollback(first.ID); err != nil {
		t.Errorf("a second hostveil fix is not an external edit: %v", err)
	}
}

// A checkpoint that predates AppliedSHA256 means "cannot tell". Refusing it
// would break recovery for everyone upgrading.
func TestOldCheckpointsWithoutHashesStillRollBack(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)
	path := filepath.Join(dir, "f.conf")
	if err := os.WriteFile(path, []byte("orig\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cp, err := store.Save(Checkpoint{ID: NewID("x.y"), FindingID: "x.y"},
		map[string][]byte{path: []byte("orig\n")})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("edited by hand\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Rollback(cp.ID); err != nil {
		t.Errorf("a pre-upgrade checkpoint must still roll back: %v", err)
	}
}

// The IDs are a year old because recent checkpoints are held back from the cap
// (minRetention).
func TestCheckpointsArePrunedOldestFirst(t *testing.T) {
	s := NewStore(t.TempDir())

	total := maxCheckpoints + 10
	ids := make([]string, 0, total)
	old := time.Now().UTC().Add(-365 * 24 * time.Hour)
	for i := range total {
		cp := Checkpoint{
			ID:        agedID(old.Add(time.Duration(i) * time.Second)),
			FindingID: "ssh.rootlogin",
			CreatedAt: time.Unix(int64(i), 0).UTC(),
		}
		saved, err := s.Save(cp, map[string][]byte{
			filepath.Join(t.TempDir(), "f"): []byte("contents"),
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, saved.ID)
	}

	kept, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != maxCheckpoints {
		t.Errorf("kept %d checkpoints, want the cap of %d", len(kept), maxCheckpoints)
	}

	// The external-edit check needs the newest record.
	newest := ids[len(ids)-1]
	if _, err := s.Get(newest); err != nil {
		t.Errorf("the newest checkpoint was pruned: %v", err)
	}
	if _, err := s.Get(ids[0]); err == nil {
		t.Error("the oldest checkpoint survived the cap")
	}
}

// agedID mints a checkpoint ID that looks as if it was written at t.
func agedID(t time.Time) string {
	return t.Format(idTimeLayout) + "-aaaaaaaa-" + fmt.Sprintf("%08x", t.UnixNano()%0xffffffff)
}

// A batch that writes more than maxCheckpoints must not prune the backups of
// its own first fixes.
func TestRecentCheckpointsAreHeldBackFromTheCap(t *testing.T) {
	s := NewStore(t.TempDir())

	total := maxCheckpoints + 10
	ids := make([]string, 0, total)
	for range total {
		saved, err := s.Save(Checkpoint{
			ID:        NewID("compose.ds006"),
			FindingID: "compose.ds006",
			CreatedAt: time.Now().UTC(),
		}, map[string][]byte{
			filepath.Join(t.TempDir(), "f"): []byte("contents"),
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, saved.ID)
	}

	for i, id := range ids {
		if _, err := s.Get(id); err != nil {
			t.Fatalf("fix %d of %d was pruned by the same batch that wrote it: %v", i+1, total, err)
		}
	}
}

// Recent checkpoints are held back, and the cap still trims the older ones
// already on disk.
func TestTheCapStillTrimsOlderCheckpoints(t *testing.T) {
	s := NewStore(t.TempDir())

	old := time.Now().UTC().Add(-365 * 24 * time.Hour)
	var oldest string
	for i := range maxCheckpoints {
		saved, err := s.Save(Checkpoint{
			ID:        agedID(old.Add(time.Duration(i) * time.Second)),
			FindingID: "ssh.rootlogin",
		}, map[string][]byte{filepath.Join(t.TempDir(), "f"): []byte("old")})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			oldest = saved.ID
		}
	}
	fresh, err := s.Save(Checkpoint{ID: NewID("ssh.rootlogin"), FindingID: "ssh.rootlogin"},
		map[string][]byte{filepath.Join(t.TempDir(), "f"): []byte("new")})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := s.Get(oldest); err == nil {
		t.Error("a year-old checkpoint survived a save that pushed the count past the cap")
	}
	if _, err := s.Get(fresh.ID); err != nil {
		t.Errorf("the checkpoint just written was pruned: %v", err)
	}
	kept, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != maxCheckpoints {
		t.Errorf("kept %d checkpoints, want the cap of %d", len(kept), maxCheckpoints)
	}
}

// A timestamp that pruning cannot read makes every checkpoint prunable, and one
// that ListReports cannot read empties the trend. Neither gives an error.
func TestMintedIDsCarryAReadableDate(t *testing.T) {
	for _, id := range []string{NewID("ssh.rootlogin"), NewScanID()} {
		at, ok := idTime(id)
		if !ok {
			t.Fatalf("no timestamp can be read out of the freshly minted ID %q", id)
		}
		if d := time.Since(at); d < 0 || d > time.Minute {
			t.Errorf("the timestamp of %q is %v away from now", id, d)
		}
	}
}

// A rolled-back checkpoint stays in the list, marked, and cannot be rolled
// back a second time.
func TestRollbackIsRecordedAndNotRepeated(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)
	path := filepath.Join(dir, "openclaw.json")
	orig := []byte(`{"bind": "lan"}`)
	applied := []byte(`{"bind": "loopback"}`)
	if err := os.WriteFile(path, applied, 0o600); err != nil {
		t.Fatal(err)
	}
	cp, err := store.Save(Checkpoint{
		ID:            NewID("agent.auth-disabled"),
		FindingID:     "agent.auth-disabled",
		AppliedSHA256: map[string]string{path: SHA256Hex(applied)},
	}, map[string][]byte{path: orig})
	if err != nil {
		t.Fatal(err)
	}
	if cp.RolledBack() {
		t.Fatal("a new checkpoint reports itself rolled back")
	}
	got, err := store.Rollback(cp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.RolledBack() {
		t.Error("Rollback returned a checkpoint without RolledBackAt")
	}
	listed, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || !listed[0].RolledBack() {
		t.Fatalf("List after rollback = %+v, want the one checkpoint marked rolled back", listed)
	}
	if _, err := store.Rollback(cp.ID); err == nil || !strings.Contains(err.Error(), "already rolled back") {
		t.Errorf("second rollback: err = %v, want an already-rolled-back refusal", err)
	}
	if _, err := store.RollbackForce(cp.ID); err == nil {
		t.Error("a forced second rollback was not refused")
	}
}

func TestInvalidCheckpointIDsAndBlobsAreRejected(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)

	// Files a traversal would reach if it were allowed.
	scansDir := filepath.Join(dir, "scans")
	if err := os.MkdirAll(scansDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(scansDir, "keep.json")
	if err := os.WriteFile(sentinel, []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), []byte(`{"id":".."}`), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"", ".", "..", "../scans", "a/b", `a\b`} {
		if _, err := store.Get(bad); err == nil {
			t.Errorf("Get(%q) succeeded, want error", bad)
		}
		if err := store.Discard(bad); err == nil {
			t.Errorf("Discard(%q) succeeded, want error", bad)
		}
		if _, err := store.Save(Checkpoint{ID: bad, FindingID: "ssh.rootlogin"}, nil); err == nil {
			t.Errorf("Save(%q) succeeded, want error", bad)
		}
		if _, err := store.SaveModes(Checkpoint{ID: bad, FindingID: "ssh.rootlogin"}, nil); err == nil {
			t.Errorf("SaveModes(%q) succeeded, want error", bad)
		}
	}

	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("Discard removed files outside checkpointsDir: %v", err)
	}

	for _, badBlob := range []string{".", "..", "../meta.json", "sub/blob", `sub\blob`} {
		cp := Checkpoint{
			ID: "20260101-000000.000-aaaaaaaa-12345678",
			Files: []BackedFile{{
				Path: "/etc/ssh/sshd_config",
				Blob: badBlob,
			}},
		}
		if err := validateCheckpoint(cp.ID, cp); err == nil {
			t.Errorf("validateCheckpoint accepted blob %q", badBlob)
		}
	}
}
