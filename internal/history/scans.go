package history

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/seolcu/hostveil/internal/platform"
)

// maxScans caps how many past scan snapshots are retained.
const maxScans = 30

func (s *Store) scansDir() string { return filepath.Join(s.dir, "scans") }

// SaveReport persists a scan snapshot (opaque JSON) under a sortable id and
// prunes those beyond maxScans. The write is atomic because the next scan
// computes its delta from the newest snapshot.
func (s *Store) SaveReport(id string, data []byte) error {
	dir := s.scansDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := platform.WriteFileAtomic(filepath.Join(dir, id+".json"), data, 0o600); err != nil {
		return err
	}
	s.pruneScans()
	return nil
}

// LastReport returns the most recent saved scan snapshot, or ok=false if
// none exists yet.
func (s *Store) LastReport() ([]byte, bool, error) {
	names, err := scanFiles(s.scansDir())
	if err != nil {
		return nil, false, err
	}
	if len(names) == 0 {
		return nil, false, nil
	}
	data, err := os.ReadFile(filepath.Join(s.scansDir(), names[len(names)-1]))
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func (s *Store) pruneScans() {
	names, err := scanFiles(s.scansDir())
	if err != nil || len(names) <= maxScans {
		return
	}
	for _, name := range names[:len(names)-maxScans] {
		_ = os.Remove(filepath.Join(s.scansDir(), name))
	}
}

// scanFiles returns scan snapshot filenames, oldest first. The ids are
// timestamp-prefixed, so lexical order is chronological.
func scanFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".json" {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

// ScanSnapshot is one saved scan: when it ran, and the bytes it was saved as.
// The store does not parse them.
type ScanSnapshot struct {
	ID   string
	At   time.Time
	Data []byte
}

// ListReports returns every retained scan snapshot, oldest first. One that has
// no parseable timestamp in its id, or that cannot be read, is skipped.
func (s *Store) ListReports() ([]ScanSnapshot, error) {
	names, err := scanFiles(s.scansDir())
	if err != nil {
		return nil, err
	}
	out := make([]ScanSnapshot, 0, len(names))
	for _, name := range names {
		id := strings.TrimSuffix(name, ".json")
		at, ok := idTime(id)
		if !ok {
			continue
		}
		//nolint:gosec // G304: this store's own scan snapshots
		data, err := os.ReadFile(filepath.Join(s.scansDir(), name))
		if err != nil {
			continue
		}
		out = append(out, ScanSnapshot{ID: id, At: at, Data: data})
	}
	return out, nil
}
