package clirender

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/seolcu/hostveil/internal/glyph"
	"github.com/seolcu/hostveil/internal/ui/uitest"
)

// TestSnapshotDump writes the CLI's rendering of uitest.PublishedReport into
// HOSTVEIL_SNAPSHOT, and is skipped otherwise. The TUI and the dashboard draw
// the same host.
//
//	HOSTVEIL_SNAPSHOT=/tmp/cli go test ./internal/clirender -run TestSnapshotDump
func TestSnapshotDump(t *testing.T) {
	dir := os.Getenv("HOSTVEIL_SNAPSHOT")
	if dir == "" {
		t.Skip("set HOSTVEIL_SNAPSHOT to a directory to dump the CLI renderings")
	}
	rep := uitest.PublishedReport()

	// Color on and off, plain and Nerd glyphs, terse and verbose.
	for _, c := range []struct {
		name string
		opts Options
	}{
		{"01-scan", Options{Color: true, Glyphs: glyph.Plain}},
		{"02-scan-verbose", Options{Color: true, Verbose: true, Glyphs: glyph.Plain}},
		{"03-scan-nerd", Options{Color: true, Glyphs: glyph.Nerd}},
		{"04-scan-nocolor", Options{Glyphs: glyph.Plain}},
	} {
		path := filepath.Join(dir, c.name+".ans")
		if err := os.WriteFile(path, []byte(Text(rep, c.opts)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
