// Package diagnostics records panics on disk, and nothing in it touches the
// network. `hostveil diagnostics` packages the records and the operator decides
// whether to share them. The package imports nothing from Hostveil, so
// internal/check, internal/core and cmd/hostveil can all use it.
package diagnostics

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"time"
)

// CrashRecord is what one panic looked like. It never carries command output,
// finding evidence or file contents, because an operator may paste it into a
// public issue.
type CrashRecord struct {
	At      time.Time `json:"at"`
	Version string    `json:"version"`
	Go      string    `json:"go"`
	OS      string    `json:"os"`
	Arch    string    `json:"arch"`
	Command string    `json:"command"` // the Hostveil subcommand that was running, e.g. "scan"
	Where   string    `json:"where"`   // what was happening: "checker ssh", "fix compose.ds016", "cli"
	Panic   string    `json:"panic"`
	Stack   string    `json:"stack"`
}

// NewRecord builds a CrashRecord for a recovered panic. The caller must capture
// stack with debug.Stack() directly inside the recover, so it names the frames
// that panicked.
func NewRecord(version, command, where string, panicValue any, stack []byte) CrashRecord {
	return CrashRecord{
		At:      time.Now(),
		Version: version,
		Go:      runtime.Version(),
		OS:      runtime.GOOS,
		Arch:    runtime.GOARCH,
		Command: command,
		Where:   where,
		Panic:   fmt.Sprintf("%v", panicValue),
		Stack:   string(stack),
	}
}

// maxRecords caps how many crash records are kept.
const maxRecords = 20

func crashesDir(dir string) string { return filepath.Join(dir, "diagnostics", "crashes") }

// RecordCrash writes one crash record under dir, the Hostveil state directory,
// and prunes older ones. It runs inside a recover, so it drops every error: a
// failure here must not keep the crash message from being printed.
func RecordCrash(dir string, rec CrashRecord) {
	cdir := crashesDir(dir)
	if err := os.MkdirAll(cdir, 0o700); err != nil {
		return
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return
	}
	name := rec.At.UTC().Format("20060102-150405.000000") + ".json"
	if err := os.WriteFile(filepath.Join(cdir, name), data, 0o600); err != nil {
		return
	}
	prune(cdir)
}

func prune(dir string) {
	names := jsonFiles(dir)
	if len(names) <= maxRecords {
		return
	}
	sort.Strings(names) // filenames are timestamp-prefixed
	for _, name := range names[:len(names)-maxRecords] {
		_ = os.Remove(filepath.Join(dir, name))
	}
}

func jsonFiles(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".json" {
			names = append(names, e.Name())
		}
	}
	return names
}

// Crashes returns up to limit of the most recent crash records, newest
// first. limit <= 0 means no limit.
func Crashes(dir string, limit int) ([]CrashRecord, error) {
	cdir := crashesDir(dir)
	names := jsonFiles(cdir)
	if names == nil {
		if _, err := os.Stat(cdir); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		return nil, nil
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	if limit > 0 && len(names) > limit {
		names = names[:limit]
	}
	out := make([]CrashRecord, 0, len(names))
	for _, name := range names {
		//nolint:gosec // G304: this package's own crash record, in its own directory
		data, err := os.ReadFile(filepath.Join(cdir, name))
		if err != nil {
			continue
		}
		var rec CrashRecord
		if json.Unmarshal(data, &rec) != nil {
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}
