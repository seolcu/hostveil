package fileperms

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

func writeMode(t *testing.T, name string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// run checks modes only: OwnerUID is the account running the suite, so its temp
// files count as correctly owned.
func run(t *testing.T, rules []Rule) []model.Finding {
	t.Helper()
	fs, err := (&Checker{Rules: rules, OwnerUID: os.Geteuid()}).Check(context.Background(), platform.Env{})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestOverPermissiveFileFlagged(t *testing.T) {
	path := writeMode(t, "shadow", 0o644)
	fs := run(t, []Rule{{Path: path, MaxMode: 0o640, Sev: model.SeverityHigh, ID: "fileperms.shadow", Title: "shadow", Desc: "d"}})
	if len(fs) != 1 || fs[0].ID != "fileperms.shadow" {
		t.Fatalf("expected fileperms.shadow, got %v", fs)
	}
	if fs[0].Severity != model.SeverityHigh {
		t.Errorf("severity = %v, want high", fs[0].Severity)
	}
	if fs[0].Evidence["expected"] != "0640" {
		t.Errorf("expected evidence = %q, want 0640", fs[0].Evidence["expected"])
	}
}

func TestCorrectModeNotFlagged(t *testing.T) {
	path := writeMode(t, "shadow", 0o640)
	fs := run(t, []Rule{{Path: path, MaxMode: 0o640, Sev: model.SeverityHigh, ID: "fileperms.shadow", Title: "shadow", Desc: "d"}})
	if len(fs) != 0 {
		t.Errorf("correct-mode file should not be flagged, got %v", fs)
	}
}

func TestStricterModeNotFlagged(t *testing.T) {
	path := writeMode(t, "shadow", 0o600)
	fs := run(t, []Rule{{Path: path, MaxMode: 0o640, Sev: model.SeverityHigh, ID: "fileperms.shadow", Title: "shadow", Desc: "d"}})
	if len(fs) != 0 {
		t.Errorf("stricter-mode file should not be flagged, got %v", fs)
	}
}

func TestMissingFileNotFlagged(t *testing.T) {
	fs := run(t, []Rule{{Path: filepath.Join(t.TempDir(), "nope"), MaxMode: 0o640, Sev: model.SeverityHigh, ID: "fileperms.shadow", Title: "shadow", Desc: "d"}})
	if len(fs) != 0 {
		t.Errorf("missing file should not be flagged, got %v", fs)
	}
}

func TestGlobHostKeysAggregated(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"ssh_host_rsa_key", "ssh_host_ed25519_key"} {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte("k"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o644); err != nil { // world-readable private key
			t.Fatal(err)
		}
	}
	fs := run(t, []Rule{{Path: filepath.Join(dir, "ssh_host_*_key"), Glob: true, MaxMode: 0o640, Sev: model.SeverityHigh, ID: "fileperms.hostkey", Title: "hostkey", Desc: "d"}})
	if len(fs) != 1 {
		t.Fatalf("expected one aggregated hostkey finding, got %v", fs)
	}
	if got := fs[0].Evidence["files"]; got == "" {
		t.Errorf("expected files evidence, got empty")
	}
}

// `systemctl mask` replaces a unit with a symlink to /dev/null, which is 0666.
func TestAMaskedUnitIsNotAWritableUnit(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(os.DevNull, filepath.Join(dir, "rpcbind.service")); err != nil {
		t.Fatal(err)
	}
	fs := run(t, []Rule{{Path: filepath.Join(dir, "*.service"), Glob: true, MaxMode: 0o644, Sev: model.SeverityHigh, ID: "fileperms.systemd-units", Title: "unit", Desc: "d"}})
	if len(fs) != 0 {
		t.Fatalf("a masked unit was judged by /dev/null's mode: %v", fs)
	}
}

func TestALinkedUnitIsJudgedByItsTarget(t *testing.T) {
	target := writeMode(t, "ssh.service", 0o666)
	dir := t.TempDir()
	if err := os.Symlink(target, filepath.Join(dir, "sshd.service")); err != nil {
		t.Fatal(err)
	}
	fs := run(t, []Rule{{Path: filepath.Join(dir, "*.service"), Glob: true, MaxMode: 0o644, Sev: model.SeverityHigh, ID: "fileperms.systemd-units", Title: "unit", Desc: "d"}})
	if len(fs) != 1 {
		t.Fatalf("a world-writable unit reached through a link was not flagged: %v", fs)
	}
}

func TestDefaultRulesConstructible(t *testing.T) {
	for _, r := range New().Rules {
		if r.ID == "" || r.Title == "" {
			t.Errorf("default rule missing id/title: %+v", r)
		}
	}
}

// classify takes the stricter of the checker's kind and the registry's, so
// declaring Manual here would hide the fix.
func TestFilePermsDeclaresAutoAndCarriesPaths(t *testing.T) {
	// writeMode uses a new directory per call, and the glob needs both files in one.
	dir := t.TempDir()
	a := filepath.Join(dir, "one")
	b := filepath.Join(dir, "two")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	fs := run(t, []Rule{{Path: filepath.Join(dir, "*"), Glob: true, MaxMode: 0o640,
		Sev: model.SeverityHigh, ID: "fileperms.hostkey", Title: "t"}})
	if len(fs) != 1 {
		t.Fatalf("expected one aggregated finding, got %d", len(fs))
	}
	f := fs[0]
	if f.Remediation != model.RemediationAuto {
		t.Errorf("remediation = %v, want Auto", f.Remediation)
	}
	paths := f.Evidence["paths"]
	if !strings.Contains(paths, a) || !strings.Contains(paths, b) {
		t.Errorf("paths evidence = %q, want both files", paths)
	}
	if strings.Contains(paths, "(") {
		t.Errorf("paths evidence must carry bare paths, got %q", paths)
	}
	if f.Evidence["expected"] != "0640" {
		t.Errorf("expected = %q, want 0640", f.Evidence["expected"])
	}
}

// filepath.Glob returns zero matches and a nil error for an unreadable directory.
func TestAnUnreadableGlobDirectoryDegradesTheDomain(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory, so the permission gap cannot be staged")
	}
	dir := filepath.Join(t.TempDir(), "ssh")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ssh_host_rsa_key"), []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	pattern := filepath.Join(dir, "ssh_host_*_key")
	if m, err := filepath.Glob(pattern); len(m) != 0 || err != nil {
		t.Fatalf("premise broken; Glob returned %v, %v", m, err)
	}

	_, err := (&Checker{Rules: []Rule{{
		Path: pattern, Glob: true, MaxMode: 0o640, Sev: model.SeverityHigh,
		ID: "fileperms.hostkey", Title: "host key", Desc: "d",
	}}}).Check(context.Background(), platform.Env{})

	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("want a PartialError so the axis reports Degraded, got %v", err)
	}
	if !strings.Contains(partial.Reason, dir) {
		t.Errorf("the unreadable directory is missing from %q", partial.Reason)
	}
}

func TestAnUnstattableFileDegradesTheDomain(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root stats every file, so the permission gap cannot be staged")
	}
	dir := filepath.Join(t.TempDir(), "etc")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "shadow")
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	if _, err := os.Stat(path); err == nil || os.IsNotExist(err) {
		t.Fatalf("premise broken; stat returned %v", err)
	}

	_, err := (&Checker{Rules: []Rule{{
		Path: path, MaxMode: 0o640, Sev: model.SeverityHigh,
		ID: "fileperms.shadow", Title: "shadow", Desc: "d",
	}}}).Check(context.Background(), platform.Env{})

	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("want a PartialError so the axis reports Degraded, got %v", err)
	}
	if !strings.Contains(partial.Reason, path) {
		t.Errorf("the unstattable file is missing from %q", partial.Reason)
	}
}

func TestAbsentFilesAreStillClean(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "not-here")
	_, err := (&Checker{Rules: []Rule{
		{Path: missing, MaxMode: 0o640, Sev: model.SeverityHigh, ID: "fileperms.shadow", Title: "s", Desc: "d"},
		{Path: filepath.Join(t.TempDir(), "ssh_host_*_key"), Glob: true, MaxMode: 0o640,
			Sev: model.SeverityHigh, ID: "fileperms.hostkey", Title: "h", Desc: "d"},
	}}).Check(context.Background(), platform.Env{})
	if err != nil {
		t.Errorf("a host missing these files is clean: %v", err)
	}
}

// Debian and Ubuntu ship /etc/crontab as 0644, which only allows reading root's
// schedule.
func TestTheDistributionDefaultCrontabIsLowNotHigh(t *testing.T) {
	var rules []Rule
	for _, r := range DefaultRules() {
		if r.Path == "/etc/crontab" {
			rules = append(rules, r)
		}
	}
	if len(rules) != 2 {
		t.Fatalf("want the writable and readable crontab rules, got %d", len(rules))
	}
	for mode, want := range map[os.FileMode]map[string]model.Severity{
		0o600: {},
		0o644: {"fileperms.crontab-readable": model.SeverityLow},
		0o664: {"fileperms.crontab-readable": model.SeverityLow, "fileperms.crontab": model.SeverityHigh},
	} {
		path := writeMode(t, "crontab", mode)
		for i := range rules {
			rules[i].Path = path
		}
		got := map[string]model.Severity{}
		for _, f := range run(t, rules) {
			got[f.ID] = f.Severity
		}
		if len(got) != len(want) {
			t.Errorf("%#o: got %v, want %v", mode, got, want)
			continue
		}
		for id, sev := range want {
			if got[id] != sev {
				t.Errorf("%#o: %s = %v, want %v", mode, id, got[id], sev)
			}
		}
	}
}

func TestWrongOwnerDeduplicatedAndPatternsUnreadableDir(t *testing.T) {
	path := writeMode(t, "crontab", 0o644)
	c := &Checker{
		OwnerUID: os.Geteuid() + 1,
		Rules: []Rule{
			{Path: path, MaxMode: 0o644, Sev: model.SeverityHigh, ID: "fileperms.crontab", Title: "a", Desc: "d"},
			{Path: path, MaxMode: 0o600, Sev: model.SeverityLow, ID: "fileperms.crontab-readable", Title: "b", Desc: "d"},
		},
	}
	fs, err := c.Check(context.Background(), platform.Env{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.ID == ownerFindingID {
			if strings.Count(f.Evidence["owner-paths"], path) != 1 {
				t.Errorf("duplicate path in owner-paths: %q", f.Evidence["owner-paths"])
			}
		}
	}

	if os.Geteuid() == 0 {
		return
	}
	locked := filepath.Join(t.TempDir(), "bin")
	if err := os.Mkdir(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	c2 := &Checker{
		Rules: []Rule{
			{Patterns: []string{filepath.Join(locked, "*-linux-gnu-as")}, MaxMode: 0o750, Sev: model.SeverityLow, ID: "fileperms.compiler", Title: "c", Desc: "d"},
		},
	}
	_, err = c2.Check(context.Background(), platform.Env{})
	var pe *check.PartialError
	if !errors.As(err, &pe) {
		t.Fatalf("unreadable Patterns dir must return PartialError, got %v", err)
	}
}
