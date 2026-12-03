package ai

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestContextSaveLoadRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state") // does not exist yet
	if err := SaveContext(dir, "a personal media server"); err != nil {
		t.Fatalf("SaveContext: %v", err)
	}
	if got := LoadContext(dir); got != "a personal media server" {
		t.Errorf("LoadContext = %q, want the saved text", got)
	}

	fi, err := os.Stat(filepath.Join(dir, contextFile))
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("context file mode = %v, want 0600", perm)
	}
}

func TestContextSaveEmptyClearsIt(t *testing.T) {
	dir := t.TempDir()
	if err := SaveContext(dir, "something"); err != nil {
		t.Fatal(err)
	}
	if err := SaveContext(dir, ""); err != nil {
		t.Fatalf("clearing: %v", err)
	}
	if got := LoadContext(dir); got != "" {
		t.Errorf("LoadContext = %q after clearing, want empty", got)
	}
	if _, err := os.Stat(filepath.Join(dir, contextFile)); !os.IsNotExist(err) {
		t.Error("the context file should have been removed")
	}
	// Clearing an already-clear context is not an error.
	if err := SaveContext(dir, ""); err != nil {
		t.Errorf("clearing an unset context: %v", err)
	}
}

func TestContextSaveRefusesOverLength(t *testing.T) {
	dir := t.TempDir()
	if err := SaveContext(dir, strings.Repeat("x", maxContextBytes+1)); err == nil {
		t.Fatal("SaveContext accepted text over the byte limit")
	}
	if got := LoadContext(dir); got != "" {
		t.Errorf("LoadContext = %q, an oversized save should have written nothing", got)
	}
}

// A missing directory or file must read as "no context set", so a caller
// never handles an error before it can build a prompt.
func TestContextLoadTolerant(t *testing.T) {
	if got := LoadContext(""); got != "" {
		t.Errorf("LoadContext(\"\") = %q, want empty", got)
	}
	if got := LoadContext(filepath.Join(t.TempDir(), "does-not-exist")); got != "" {
		t.Errorf("LoadContext of a missing dir = %q, want empty", got)
	}
}

func TestContextClearDoesNotCreateDirectoryAndLoadIsBounded(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "never-created")
	if err := SaveContext(missing, ""); err != nil {
		t.Fatalf("SaveContext clear on missing dir: %v", err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("clearing context created missing directory %s", missing)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, contextFile), []byte(strings.Repeat("x", maxContextBytes+1000)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LoadContext(dir); got != "" {
		t.Errorf("oversized context file should not be loaded, got len=%d", len(got))
	}
}
