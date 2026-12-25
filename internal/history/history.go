// Package history is the recovery layer. Before a fix changes a file, the
// engine backs the original up here as a checkpoint. It is the only backup
// there is, whichever UI applied the fix.
package history

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/seolcu/hostveil/internal/platform"
)

// BackedFile records one file captured in a checkpoint.
//
// Blob is empty for a mode-only entry. Copying the bytes would put a second
// copy of files like /etc/shadow on disk to undo a chmod.
type BackedFile struct {
	Path string      `json:"path"` // original absolute path
	Root string      `json:"root,omitempty"`
	Blob string      `json:"blob,omitempty"`
	Mode os.FileMode `json:"mode"`
	// Owner is the file's owner before the fix changed it. Nil means the owner
	// was not touched, or that the checkpoint predates the field.
	Owner *Owner `json:"owner,omitempty"`
	// BlobSHA256 is the hash of the backup itself, checked before the blob is
	// written back. Empty on checkpoints that predate it (see verifyBlob).
	BlobSHA256 string `json:"blob_sha256,omitempty"`

	// Created records that the fix brought this file into existence, so
	// restoring it means deleting it. An empty Blob cannot stand for this:
	// mode-only entries have one too, and rollback must not delete those files.
	Created bool `json:"created,omitempty"`
}

// Checkpoint is a restore point created when a fix is applied.
type Checkpoint struct {
	ID        string `json:"id"`
	FindingID string `json:"finding_id"`
	// FindingKey is the finding's source|id|service key. FindingID alone
	// collides across services, and rollback needs to un-mark the right
	// finding. Empty on checkpoints that predate it, which match on FindingID.
	FindingKey     string       `json:"finding_key,omitempty"`
	Label          string       `json:"label"`
	CreatedAt      time.Time    `json:"created_at"`
	Files          []BackedFile `json:"files"`
	Diff           string       `json:"diff,omitempty"`
	RestartService string       `json:"restart_service,omitempty"`
	// Commands records what an exec fix ran. Files is empty for those, so
	// they cannot be rolled back.
	Commands [][]string `json:"commands,omitempty"`
	// AppliedSHA256 maps each edited path to the SHA-256 of what the fix wrote,
	// so rollback can notice a later edit by somebody else. A missing entry
	// means "cannot tell", which is different from "unchanged".
	AppliedSHA256 map[string]string `json:"applied_sha256,omitempty"`
	// SafeRoots records descriptor roots for paths controlled by another
	// account. Empty on checkpoints that predate it.
	SafeRoots map[string]string `json:"safe_roots,omitempty"`
	// AfterRestore is the fix's AfterWrite, rerun after a rollback: a daemon
	// keeps running from the edited file until something restarts it.
	AfterRestore [][]string `json:"after_restore,omitempty"`
	// RestoreNow is fix.Action.RestoreNow, run after the restore. Its failure
	// is ignored, because a host that refuses it also refused the apply's
	// ApplyNow and nothing at runtime changed.
	RestoreNow [][]string `json:"restore_now,omitempty"`
	// RolledBackAt is when a rollback restored every file of this checkpoint.
	// Zero means it has not been rolled back.
	RolledBackAt time.Time `json:"rolled_back_at,omitzero"`
}

// Reversible reports whether the checkpoint backed up files to restore.
func (c Checkpoint) Reversible() bool { return len(c.Files) > 0 }

// RolledBack reports whether a rollback already restored this checkpoint.
func (c Checkpoint) RolledBack() bool { return !c.RolledBackAt.IsZero() }

// Store persists checkpoints under a directory.
type Store struct {
	dir string
}

// NewStore returns a Store rooted at dir.
func NewStore(dir string) *Store { return &Store{dir: dir} }

// Dir returns the directory the store is rooted at, so a caller can keep
// other state beside the checkpoints and scans.
func (s *Store) Dir() string { return s.dir }

// DefaultDir returns the data directory: system-wide for root, per-user
// otherwise.
func DefaultDir() string {
	if os.Geteuid() == 0 {
		return "/var/lib/hostveil"
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".local", "share", "hostveil")
	}
	return filepath.Join(os.TempDir(), "hostveil")
}

func (s *Store) checkpointsDir() string { return filepath.Join(s.dir, "checkpoints") }

func validSegment(s string) bool {
	return s != "" && s != "." && s != ".." && filepath.Base(s) == s && !strings.ContainsAny(s, `/\`)
}

// Save writes a checkpoint: the backup blobs, then meta.json. backups maps
// each original path to its original bytes. The stored Checkpoint, with
// resolved blob names, is returned.
func (s *Store) Save(cp Checkpoint, backups map[string][]byte) (Checkpoint, error) {
	if !validSegment(cp.ID) {
		return Checkpoint{}, fmt.Errorf("invalid checkpoint id %q", cp.ID)
	}
	dir := filepath.Join(s.checkpointsDir(), cp.ID)
	if err := os.MkdirAll(filepath.Join(dir, "files"), 0o700); err != nil {
		return Checkpoint{}, err
	}

	cp.Files = cp.Files[:0]
	for path, data := range backups {
		blob := blobName(path)
		mode := os.FileMode(0o600)
		if fi, err := os.Stat(path); err == nil {
			mode = fi.Mode().Perm()
		}
		// Atomic and fsynced: the file this copies is overwritten moments later,
		// and one crash must not damage both.
		if err := platform.WriteFileAtomic(filepath.Join(dir, "files", blob), data, 0o600); err != nil {
			discardUnfinished(dir, cp.ID)
			return Checkpoint{}, err
		}
		cp.Files = append(cp.Files, BackedFile{
			Path: path, Root: cp.SafeRoots[path], Blob: blob, Mode: mode, BlobSHA256: SHA256Hex(data),
		})
	}
	sort.Slice(cp.Files, func(i, j int) bool { return cp.Files[i].Path < cp.Files[j].Path })

	if err := s.writeMeta(dir, cp); err != nil {
		discardUnfinished(dir, cp.ID)
		return Checkpoint{}, err
	}
	s.pruneCheckpoints()
	return cp, nil
}

// Discard removes a finished checkpoint whose fix then failed to land.
// Keeping it would list a fix that never happened, and its AppliedSHA256
// would weaken the external-edit check for that path.
//
// The caller must be sure the host is unchanged. Nothing here can check that.
func (s *Store) Discard(id string) error {
	if !validSegment(id) {
		return fmt.Errorf("invalid checkpoint id %q", id)
	}
	return os.RemoveAll(filepath.Join(s.checkpointsDir(), id))
}

// discardUnfinished removes the directory of a Save that could not complete.
//
// A directory holding a meta.json is a finished checkpoint and is left alone.
// An invalid ID is refused, because an empty one would make dir the parent of
// every checkpoint on the host.
func discardUnfinished(dir, id string) {
	if !validSegment(id) {
		return
	}
	if _, err := os.Stat(filepath.Join(dir, "meta.json")); err == nil {
		return
	}
	_ = os.RemoveAll(dir)
}

// writeMeta persists the checkpoint's metadata atomically. It must run after
// the blobs are written: List and Get read meta.json, so a checkpoint exists
// exactly when its metadata does, and an interrupted Save is never restored.
func (s *Store) writeMeta(dir string, cp Checkpoint) error {
	meta, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	return platform.WriteFileAtomic(filepath.Join(dir, "meta.json"), meta, 0o600)
}

// maxCheckpoints caps how many restore points are kept. It is far looser than
// maxScans because discarding a checkpoint discards the ability to undo its
// fix. minRetention holds recent ones back from the cap.
const maxCheckpoints = 200

// minRetention is how long a checkpoint is held back from maxCheckpoints.
// Pruning runs on every save, so without it a `fix --all` that writes more
// than maxCheckpoints would prune the backups of its own first fixes. An hour
// covers one run and the time an operator needs to notice a problem.
const minRetention = time.Hour

// idTimeLayout is the timestamp prefix of every checkpoint and scan ID.
// NewID, NewScanID and idTime must share it: a checkpoint whose ID does not
// parse counts as prunable, so a mismatch would disable minRetention without
// an error.
const idTimeLayout = "20060102-150405.000"

// idTime recovers when an ID was minted from its timestamp prefix. ok is
// false for an ID it cannot date, such as a stray directory. Pruning treats
// those as old, so that they cannot stay forever.
func idTime(id string) (time.Time, bool) {
	if len(id) < len(idTimeLayout) {
		return time.Time{}, false
	}
	at, err := time.ParseInLocation(idTimeLayout, id[:len(idTimeLayout)], time.UTC)
	if err != nil {
		return time.Time{}, false
	}
	return at, true
}

// pruneCheckpoints removes restore points that are both beyond maxCheckpoints
// and older than minRetention.
//
// It must go oldest first. The external-edit check looks for a checkpoint that
// recorded writing a file's current content, and the newest one holds it.
//
// Order and age come from the timestamp-prefixed directory names, because
// List would parse every checkpoint on disk on every fix. A failure to prune
// is ignored: the fix itself has succeeded by then.
func (s *Store) pruneCheckpoints() {
	dir := s.checkpointsDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	if len(names) <= maxCheckpoints {
		return
	}
	sort.Strings(names) // oldest first
	cutoff := time.Now().UTC().Add(-minRetention)
	for _, name := range names[:len(names)-maxCheckpoints] {
		// The names are chronological, so everything left is newer still.
		if at, ok := idTime(name); ok && at.After(cutoff) {
			return
		}
		_ = os.RemoveAll(filepath.Join(dir, name))
	}
}

// SaveModes writes a checkpoint that restores permissions only. modes maps
// each path to the mode it had before the fix ran. No blobs are stored.
func (s *Store) SaveModes(cp Checkpoint, modes map[string]os.FileMode) (Checkpoint, error) {
	return s.SaveModesAndOwners(cp, modes, nil)
}

// Owner is a uid and gid pair as a checkpoint records it.
type Owner struct {
	UID int `json:"uid"`
	GID int `json:"gid"`
}

// SaveModesAndOwners is SaveModes for a fix that also changes owners. owners
// names the prior owner of each path whose owner the fix changes.
func (s *Store) SaveModesAndOwners(cp Checkpoint, modes map[string]os.FileMode, owners map[string]Owner) (Checkpoint, error) {
	files := make([]BackedFile, 0, len(modes))
	for path, mode := range modes {
		bf := BackedFile{Path: path, Root: cp.SafeRoots[path], Mode: mode}
		if o, ok := owners[path]; ok {
			bf.Owner = &o
		}
		files = append(files, bf)
	}
	return s.saveBlobless(cp, files)
}

// SaveCreations writes a checkpoint for a fix that created files which did
// not exist before. Restoring it deletes them, so there are no blobs.
func (s *Store) SaveCreations(cp Checkpoint, paths []string) (Checkpoint, error) {
	files := make([]BackedFile, 0, len(paths))
	for _, path := range paths {
		files = append(files, BackedFile{Path: path, Root: cp.SafeRoots[path], Created: true})
	}
	return s.saveBlobless(cp, files)
}

// saveBlobless writes a checkpoint whose entries carry no backed-up bytes. As
// in Save, the metadata is written last and a failed write removes the
// directory.
func (s *Store) saveBlobless(cp Checkpoint, files []BackedFile) (Checkpoint, error) {
	if !validSegment(cp.ID) {
		return Checkpoint{}, fmt.Errorf("invalid checkpoint id %q", cp.ID)
	}
	dir := filepath.Join(s.checkpointsDir(), cp.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Checkpoint{}, err
	}

	cp.Files = files
	sort.Slice(cp.Files, func(i, j int) bool { return cp.Files[i].Path < cp.Files[j].Path })

	if err := s.writeMeta(dir, cp); err != nil {
		discardUnfinished(dir, cp.ID)
		return Checkpoint{}, err
	}
	s.pruneCheckpoints()
	return cp, nil
}

// List returns all checkpoints, newest first. A *DamagedError comes with the
// readable ones when some metadata could not be read.
func (s *Store) List() ([]Checkpoint, error) {
	entries, err := os.ReadDir(s.checkpointsDir())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var cps []Checkpoint
	var damaged []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		cp, err := s.Get(e.Name())
		switch {
		case errors.Is(err, fs.ErrNotExist):
			// No meta.json: a Save that did not finish. The backup precedes the
			// write, so the target file was never touched and there is nothing to
			// undo or report.
			continue
		case err != nil:
			// Metadata that exists and cannot be read is damage: a fix that was
			// applied can no longer be rolled back, and the operator has to know.
			damaged = append(damaged, e.Name())
			continue
		}
		cps = append(cps, cp)
	}
	// A batch fix writes several checkpoints within CreatedAt's millisecond, and
	// sort.Slice is not stable, so ties break on ID.
	sort.Slice(cps, func(i, j int) bool {
		if !cps[i].CreatedAt.Equal(cps[j].CreatedAt) {
			return cps[i].CreatedAt.After(cps[j].CreatedAt)
		}
		return cps[i].ID > cps[j].ID
	})
	if len(damaged) > 0 {
		sort.Strings(damaged)
		return cps, &DamagedError{IDs: damaged}
	}
	return cps, nil
}

// DamagedError reports checkpoints whose metadata could not be read. List
// returns it alongside the readable checkpoints.
type DamagedError struct{ IDs []string }

func (e *DamagedError) Error() string {
	return fmt.Sprintf("some fixes cannot be rolled back, because their records are damaged (%d): %s",
		len(e.IDs), strings.Join(e.IDs, ", "))
}

// IsDamaged reports whether err is a DamagedError, which tells "the list is
// incomplete" from "the list failed".
func IsDamaged(err error) bool {
	var d *DamagedError
	return errors.As(err, &d)
}

// Get loads one checkpoint by ID.
func (s *Store) Get(id string) (Checkpoint, error) {
	if !validSegment(id) {
		return Checkpoint{}, fmt.Errorf("invalid checkpoint id %q", id)
	}
	//nolint:gosec // G304: a checkpoint ID under the store's own directory
	data, err := os.ReadFile(filepath.Join(s.checkpointsDir(), id, "meta.json"))
	if err != nil {
		return Checkpoint{}, err
	}
	var cp Checkpoint
	if err := json.Unmarshal(data, &cp); err != nil {
		return Checkpoint{}, err
	}
	if err := validateCheckpoint(id, cp); err != nil {
		return Checkpoint{}, err
	}
	return cp, nil
}

func validateCheckpoint(id string, cp Checkpoint) error {
	if cp.ID != "" && cp.ID != id {
		return fmt.Errorf("checkpoint %s metadata claims id %q", id, cp.ID)
	}
	seen := map[string]bool{}
	for _, bf := range cp.Files {
		if !filepath.IsAbs(bf.Path) || seen[bf.Path] {
			return fmt.Errorf("checkpoint %s contains an invalid or duplicate path %q", id, bf.Path)
		}
		seen[bf.Path] = true
		if bf.Blob != "" && !validSegment(bf.Blob) {
			return fmt.Errorf("checkpoint %s contains an invalid blob name %q", id, bf.Blob)
		}
		if bf.Root != "" {
			rel, err := filepath.Rel(filepath.Clean(bf.Root), filepath.Clean(bf.Path))
			if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
				return fmt.Errorf("checkpoint %s path %q escapes safe root %q", id, bf.Path, bf.Root)
			}
		}
		if bf.BlobSHA256 != "" {
			decoded, err := hex.DecodeString(bf.BlobSHA256)
			if err != nil || len(decoded) != sha256.Size {
				return fmt.Errorf("checkpoint %s has an invalid backup checksum for %s", id, bf.Path)
			}
		}
	}
	return nil
}

// ExternalEditError reports that a file changed after the fix wrote it, so
// rolling back would discard that change. The rollback declined and the user
// can still force it, which UIs must show differently from a failure.
type ExternalEditError struct {
	CheckpointID string
	Path         string
}

func (e *ExternalEditError) Error() string {
	return fmt.Sprintf("%s changed after the fix was applied", e.Path)
}

// checkUnmodified reports whether a file still holds content that Hostveil
// wrote, given the writes every checkpoint recorded.
//
// Comparing against this checkpoint alone would be wrong: two fixes in one
// compose file leave the second fix's content when the first is rolled back
// (TestRollbackUnmarksOnlyTheCheckpointedService).
//
// A checkpoint with no recorded hash and a file that cannot be read both mean
// "cannot tell", and the rollback proceeds.
func checkUnmodified(cp Checkpoint, bf BackedFile, known recordedWrites) error {
	if cp.AppliedSHA256[bf.Path] == "" {
		return nil // this checkpoint predates the recording; cannot tell
	}
	var data []byte
	var err error
	if bf.Root != "" {
		data, err = platform.ReadFileBeneath(bf.Root, bf.Path, 64<<20)
	} else {
		data, err = os.ReadFile(bf.Path) // path recorded by a fix this tool applied
	}
	if err != nil {
		return nil
	}
	sum := SHA256Hex(data)
	// A file that already holds its backup loses nothing, and refusing it would
	// block the retry of a partial restore.
	if sum == bf.BlobSHA256 || known.has(bf.Path, sum) {
		return nil
	}
	return &ExternalEditError{CheckpointID: cp.ID, Path: bf.Path}
}

// recordedWrites maps each path to every content hash some checkpoint
// recorded writing to it. A nil map means the checkpoints could not be
// enumerated, and has then answers true so that the rollback the operator
// asked for can proceed.
type recordedWrites map[string]map[string]bool

func (w recordedWrites) has(path, sum string) bool {
	if w == nil {
		return true
	}
	return w[path][sum]
}

// recordedWrites builds the index once per rollback, so that List does not run
// for every file.
func (s *Store) recordedWrites() recordedWrites {
	cps, err := s.List()
	// An incomplete index is worse than none: a missing checkpoint would turn
	// an accurate rollback into a false "you edited this" refusal.
	if err != nil {
		return nil
	}
	out := recordedWrites{}
	for _, c := range cps {
		for path, sum := range c.AppliedSHA256 {
			if out[path] == nil {
				out[path] = map[string]bool{}
			}
			out[path][sum] = true
		}
	}
	return out
}

// SHA256Hex hashes content the way Rollback compares it, for the engine to
// record what a fix wrote.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// verifyBlob refuses to restore a backup whose bytes changed since it was
// taken. A blob with no recorded hash predates the field and is restored, so
// that upgrading does not break rollback.
func verifyBlob(bf BackedFile, data []byte) error {
	if bf.BlobSHA256 == "" || SHA256Hex(data) == bf.BlobSHA256 {
		return nil
	}
	return fmt.Errorf("the backup of %s is damaged (%d bytes, wrong checksum), "+
		"so it was not restored", bf.Path, len(data))
}

// Rollback restores every backed-up file in a checkpoint to its original
// bytes and mode, refusing if any of them changed after the fix wrote it.
// The checkpoint is returned so the caller can name a service to restart.
func (s *Store) Rollback(id string) (Checkpoint, error) {
	return s.rollback(id, false)
}

// RollbackForce restores the checkpoint even when a file changed after the
// fix wrote it. Rollback writes no checkpoint of its own, so the caller must
// have told the user what they are discarding.
func (s *Store) RollbackForce(id string) (Checkpoint, error) {
	return s.rollback(id, true)
}

func (s *Store) rollback(id string, force bool) (Checkpoint, error) {
	cp, err := s.Get(id)
	if err != nil {
		return Checkpoint{}, err
	}
	if !cp.Reversible() {
		return cp, fmt.Errorf("checkpoint %s has no backed-up files to restore", id)
	}
	if cp.RolledBack() {
		return cp, fmt.Errorf("checkpoint %s was already rolled back at %s", id,
			cp.RolledBackAt.Local().Format("2006-01-02 15:04:05"))
	}

	// Check every file before touching any of them, so that a refusal leaves
	// the host as it was.
	if !force {
		known := s.recordedWrites()
		for _, bf := range cp.Files {
			if err := checkUnmodified(cp, bf, known); err != nil {
				return cp, err
			}
		}
	}

	// For the same reason, read and verify every blob before writing any.
	dir := filepath.Join(s.checkpointsDir(), id, "files")
	blobs := make(map[string][]byte, len(cp.Files))
	for _, bf := range cp.Files {
		if bf.Blob == "" {
			continue // mode-only entry; the contents were never touched
		}
		//nolint:gosec // G304: a blob this store wrote, in its own directory
		data, err := os.ReadFile(filepath.Join(dir, bf.Blob))
		if err != nil {
			return cp, err
		}
		if err := verifyBlob(bf, data); err != nil {
			return cp, err
		}
		blobs[bf.Path] = data
	}

	// Writes start here and can still fail part-way, on a full disk for
	// example. Finish the files that can be finished and report which those
	// were.
	var restored, failed []string
	var errs []error
	for _, bf := range cp.Files {
		// Restoring a created file means removing it. One that is already gone is
		// the desired end state.
		if bf.Created {
			var removeErr error
			if bf.Root != "" {
				removeErr = platform.RemoveBeneath(bf.Root, bf.Path)
			} else {
				removeErr = os.Remove(bf.Path)
			}
			if removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
				failed, errs = append(failed, bf.Path), append(errs, removeErr)
				continue
			}
			restored = append(restored, bf.Path)
			continue
		}
		if data, ok := blobs[bf.Path]; ok {
			// Rollback keeps no backup of its own, so an interrupted write that
			// truncated the file would be unrecoverable.
			var writeErr error
			if bf.Root != "" {
				current, readErr := platform.ReadFileBeneath(bf.Root, bf.Path, 64<<20)
				switch {
				case readErr == nil:
					writeErr = platform.WriteFileAtomicBeneath(bf.Root, bf.Path, data, bf.Mode, current, false)
				case errors.Is(readErr, fs.ErrNotExist):
					writeErr = platform.WriteFileAtomicBeneath(bf.Root, bf.Path, data, bf.Mode, nil, true)
				default:
					writeErr = readErr
				}
			} else {
				writeErr = platform.WriteFileAtomic(bf.Path, data, bf.Mode)
			}
			if writeErr != nil {
				failed, errs = append(failed, bf.Path), append(errs, writeErr)
				continue
			}
		}
		// A mode-only entry reaches here without a write, so the mode always
		// needs its own chmod. No-follow, because these paths can be in a user's
		// home and the account that owns it can have put a symlink there, which
		// would carry root's chmod to the link's target. A file that is gone is
		// not a failure to restore it.
		var chmodErr error
		if bf.Root != "" {
			chmodErr = platform.ChmodBeneath(bf.Root, bf.Path, bf.Mode)
		} else {
			chmodErr = platform.ChmodNoFollow(bf.Path, bf.Mode)
		}
		if chmodErr != nil && !errors.Is(chmodErr, fs.ErrNotExist) {
			failed, errs = append(failed, bf.Path), append(errs, chmodErr)
			continue
		}
		if bf.Owner != nil {
			if err := platform.ChownNoFollowPath(bf.Path, bf.Owner.UID, bf.Owner.GID); err != nil && !errors.Is(err, fs.ErrNotExist) {
				failed, errs = append(failed, bf.Path), append(errs, err)
				continue
			}
		}
		restored = append(restored, bf.Path)
	}
	if len(errs) > 0 {
		return cp, &PartialRestoreError{Restored: restored, Failed: failed, Err: errors.Join(errs...)}
	}
	// A failure to record this does not fail the rollback, because the files
	// are restored. The history then keeps offering the entry, and a second
	// attempt writes the same bytes again.
	cp.RolledBackAt = time.Now().UTC()
	if err := s.writeMeta(filepath.Join(s.checkpointsDir(), id), cp); err != nil {
		cp.RolledBackAt = time.Time{}
	}
	return cp, nil
}

// PartialRestoreError reports a rollback that wrote some of a checkpoint's
// files and not others. It names both halves. The checkpoint stays, and a second
// Rollback finishes the rest.
type PartialRestoreError struct {
	Restored []string
	Failed   []string
	Err      error
}

func (e *PartialRestoreError) Error() string {
	return fmt.Sprintf("restored %d of %d files; %d could not be written (%s): %v",
		len(e.Restored), len(e.Restored)+len(e.Failed), len(e.Failed),
		strings.Join(e.Failed, ", "), e.Err)
}

func (e *PartialRestoreError) Unwrap() error { return e.Err }

// NewID returns a sortable checkpoint ID from the current time and the finding
// it fixes.
//
// The random suffix is required. The timestamp resolves to a millisecond, so a
// batch fixing one finding ID on several services would mint one ID for all of
// them, and each Save would overwrite the previous backup with the
// already-modified file.
func NewID(findingID string) string {
	return time.Now().UTC().Format(idTimeLayout) + "-" + blobName(findingID)[:8] + "-" + randomSuffix()
}

// randomSuffix returns 4 bytes of hex. If the system CSPRNG fails it uses the
// nanosecond clock, which still separates same-millisecond checkpoints.
func randomSuffix() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano()%0xffffffff, 16)
	}
	return hex.EncodeToString(b[:])
}

// NewScanID returns a sortable ID for a scan snapshot. The random suffix keeps
// two scans in one millisecond from sharing a filename.
func NewScanID() string {
	return time.Now().UTC().Format(idTimeLayout) + "-" + randomSuffix()
}

// blobName returns a filesystem-safe name derived from a path.
func blobName(path string) string {
	sum := sha256.Sum256([]byte(path))
	return hex.EncodeToString(sum[:])
}
