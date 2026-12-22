package platform

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// adminBin writes a file of the given name into a directory that is not on PATH,
// and points adminDirs at it for the duration of the test.
func adminBin(t *testing.T, name string, mode os.FileMode) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), mode); err != nil {
		t.Fatal(err)
	}
	saved := adminDirs
	adminDirs = []string{dir}
	t.Cleanup(func() { adminDirs = saved })
	return path
}

// Debian leaves /usr/sbin off a non-root user's PATH. If the search missed it, a
// host running ufw would be reported as having no firewall.
func TestLookPathFindsAToolThatOnlyLivesInAnAdminDir(t *testing.T) {
	// A name PATH cannot resolve, so only the admin-directory search can find it.
	const name = "hostveil-test-fw"
	want := adminBin(t, name, 0o755)

	got, err := DefaultRunner{}.LookPath(name)
	if err != nil {
		t.Fatalf("LookPath(%q) = %v; a binary in an admin directory is installed, "+
			"and reporting it absent is what turned a running ufw into a High finding", name, err)
	}
	if got != want {
		t.Errorf("LookPath(%q) = %q, want %q", name, got, want)
	}
	if !Has(DefaultRunner{}, name) {
		t.Error("Has disagrees with LookPath; Has is what the firewall probe calls")
	}
}

func TestLookPathIgnoresANonExecutableFileInAnAdminDir(t *testing.T) {
	const name = "hostveil-test-notabin"
	adminBin(t, name, 0o644)

	r := DefaultRunner{}
	if got, err := r.LookPath(name); err == nil {
		t.Errorf("LookPath(%q) = %q, want an error: the file is not executable", name, got)
	}
}

func TestLookPathIgnoresADirectoryInAnAdminDir(t *testing.T) {
	const name = "hostveil-test-dir"
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
		t.Fatal(err)
	}
	saved := adminDirs
	adminDirs = []string{dir}
	t.Cleanup(func() { adminDirs = saved })

	r := DefaultRunner{}
	if got, err := r.LookPath(name); err == nil {
		t.Errorf("LookPath(%q) = %q, want an error", name, got)
	}
}

// Resolving the basename under /usr/sbin would run a different program.
func TestLookPathDoesNotRewriteAPathTheCallerGave(t *testing.T) {
	const name = "hostveil-test-explicit"
	adminBin(t, name, 0o755)

	r := DefaultRunner{}
	if got, err := r.LookPath("./" + name); err == nil {
		t.Errorf("LookPath(%q) = %q; a relative or absolute path must not be "+
			"resolved out of an admin directory", "./"+name, got)
	}
}

// A host that shadows a tool earlier on PATH keeps its own answer.
func TestPathStillWinsOverTheAdminDirs(t *testing.T) {
	const name = "hostveil-test-shadowed"
	adminBin(t, name, 0o755)

	onPath := t.TempDir()
	preferred := filepath.Join(onPath, name)
	if err := os.WriteFile(preferred, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", onPath)

	got, err := DefaultRunner{}.LookPath(name)
	if err != nil {
		t.Fatal(err)
	}
	if got != preferred {
		t.Errorf("LookPath(%q) = %q, want the one on PATH at %q", name, got, preferred)
	}
}

func TestRunExecutesAToolThatOnlyLivesInAnAdminDir(t *testing.T) {
	const name = "hostveil-test-run-admin"
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\nprintf 'from-admin'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	saved := adminDirs
	adminDirs = []string{dir}
	t.Cleanup(func() { adminDirs = saved })

	out, err := DefaultRunner{}.Run(context.Background(), name)
	if err != nil {
		t.Fatalf("Run(%q) failed: %v", name, err)
	}
	if string(out) != "from-admin" {
		t.Errorf("Run(%q) = %q, want %q", name, out, "from-admin")
	}
}
