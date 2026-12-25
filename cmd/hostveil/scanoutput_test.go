package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportOutputIsPrivateAndRefusesSymlinks(t *testing.T) {
	t.Setenv("SUDO_UID", "")
	t.Setenv("SUDO_GID", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	if err := writeReport(path, []byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("new report mode = %v, want 0600", fi.Mode().Perm())
	}

	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "linked-report")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if err := writeReport(link, []byte("overwrite")); err == nil {
		t.Fatal("writeReport accepted a symlink")
	}
	got, _ := os.ReadFile(victim)
	if string(got) != "keep" {
		t.Fatalf("symlink target was overwritten: %q", got)
	}
}

// Ctrl-C kills the commands a scan runs, and what is left looks like a host with
// nothing on it.
func TestAnInterruptedScanKeepsTheEarlierReport(t *testing.T) {
	for name, cmd := range map[string]func(context.Context, string) int{
		"scan": func(ctx context.Context, p string) int { return cmdScan(ctx, []string{"--json", "--output", p}) },
		"export": func(ctx context.Context, p string) int {
			return cmdExport(ctx, []string{"--format", "json", "--output", p})
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixtureHost(t)
			t.Setenv("HOSTVEIL_NO_UPDATE_CHECK", "1")
			path := filepath.Join(t.TempDir(), "report.json")
			if err := os.WriteFile(path, []byte("earlier"), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			var code int
			msg := captureStderr(t, func() { code = cmd(ctx, path) })
			if code != exitIncomplete || !strings.Contains(msg, "interrupted") {
				t.Errorf("exit %d, want %d and the reason; stderr:\n%s", code, exitIncomplete, msg)
			}
			if got, _ := os.ReadFile(path); string(got) != "earlier" {
				t.Errorf("the earlier report was replaced by:\n%s", got)
			}
		})
	}
}

// "no safe fixes" and "the scan did not find it" are answers about the host, and
// an interrupted scan has none.
func TestFixAndExplainReportAnInterruptedScan(t *testing.T) {
	t.Setenv("HOSTVEIL_NO_UPDATE_CHECK", "1")
	for _, args := range [][]string{
		{"fix", "--all"}, {"fix", "compose.ds018"}, {"explain"}, {"explain", "compose.ds018"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			fixtureHost(t)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			var code int
			msg := captureStderr(t, func() { code, _ = runCmd(t, func() int { return run(ctx, args) }) })
			if code != 1 || !strings.Contains(msg, "interrupted") {
				t.Errorf("exit %d, want 1 and the reason; stderr:\n%s", code, msg)
			}
		})
	}
}
