package platform

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestRunSurfacesStderr(t *testing.T) {
	_, err := DefaultRunner{}.Run(context.Background(), "sh", "-c", "echo 'permission denied' >&2; exit 1")
	if err == nil {
		t.Fatal("expected an error from a non-zero exit")
	}
	if !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("stderr not surfaced in error: %q", err)
	}
	if !strings.Contains(err.Error(), "exit status 1") {
		t.Errorf("original exit error not preserved: %q", err)
	}
}

func TestRunTruncatesStderr(t *testing.T) {
	_, err := DefaultRunner{}.Run(context.Background(), "sh", "-c", "head -c 5000 /dev/zero | tr '\\0' 'x' >&2; exit 1")
	if err == nil {
		t.Fatal("expected an error from a non-zero exit")
	}
	if n := utf8.RuneCountInString(err.Error()); n > maxStderr+80 {
		t.Errorf("error message not truncated: %d runes", n)
	}
}

func TestCleanStderrTruncatesOnRuneBoundary(t *testing.T) {
	got := cleanStderr([]byte(strings.Repeat("가", maxStderr*2)))
	if !utf8.ValidString(got) {
		t.Errorf("truncation split a rune: %q", got)
	}
}

// Reason is rendered inline in list views.
func TestCleanStderrCollapsesToOneLine(t *testing.T) {
	got := cleanStderr([]byte("first line\nsecond line\n\n  third  \n"))
	if want := "first line second line third"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestCleanStderrRemovesEscapeSequences(t *testing.T) {
	if got := cleanStderr([]byte("no such \x1b]0;x\x07file")); got != "no such ]0;xfile" {
		t.Errorf("got %q", got)
	}
}

func TestRunLeavesOtherErrorsAlone(t *testing.T) {
	out, err := DefaultRunner{}.Run(context.Background(), "sh", "-c", "echo hello")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.TrimSpace(string(out)) != "hello" {
		t.Errorf("got %q, want %q", out, "hello")
	}

	if _, err := (DefaultRunner{}).Run(context.Background(), "sh", "-c", "exit 3"); err == nil {
		t.Fatal("expected an error from a non-zero exit")
	} else if err.Error() != "exit status 3" {
		t.Errorf("empty stderr should leave the error untouched, got %q", err)
	}
}

// A wedged Docker daemon never answers.
func TestRunBoundsACommandThatNeverReturns(t *testing.T) {
	r := DefaultRunner{Timeout: 200 * time.Millisecond}
	start := time.Now()
	_, err := r.Run(context.Background(), "sleep", "30")
	if err == nil {
		t.Fatal("a command past the timeout must be an error")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("Run took %v; the timeout did not bound it", elapsed)
	}
	if !strings.Contains(err.Error(), "did not respond within") {
		t.Errorf("the error must say the command timed out, got %q", err)
	}
	if !strings.Contains(err.Error(), "sleep") {
		t.Errorf("the error must name the command, got %q", err)
	}
}

// The CVE checker gives Trivy minutes.
func TestCallerDeadlineOverridesTheDefault(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	r := DefaultRunner{Timeout: time.Hour}
	start := time.Now()
	if _, err := r.Run(ctx, "sleep", "30"); err == nil {
		t.Fatal("expected the caller's deadline to fire")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("Run took %v; the caller's deadline was ignored", elapsed)
	}
}

func TestRunDoesNotWaitOnALingeringGrandchild(t *testing.T) {
	r := DefaultRunner{Timeout: 200 * time.Millisecond}
	done := make(chan struct{})
	go func() {
		// The grandchild keeps the inherited stdout open.
		_, _ = r.Run(context.Background(), "sh", "-c", "sleep 30 & exit 0")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("Run blocked on a grandchild holding the output pipe")
	}
}

func TestCancelledCommandSaysSo(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	_, err := DefaultRunner{}.Run(ctx, "sleep", "30")
	if err == nil {
		t.Fatal("expected an error from a cancelled command")
	}
	if !strings.Contains(err.Error(), "interrupted") {
		t.Errorf("a cancelled command must not read as a timeout, got %q", err)
	}
}

// sudo passes the operator's locale through, and the parsers match English text.
// LC_ALL, because gettext prefers LANGUAGE over LANG.
func TestRunPinsTheLocaleSoParsersReadEnglish(t *testing.T) {
	out, err := DefaultRunner{}.Run(context.Background(), "sh", "-c", "echo \"[$LC_ALL]\"")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(out)); got != "[C]" {
		t.Errorf("LC_ALL in the command's environment = %s, want [C]", got)
	}
}

// Commands need PATH, and DOCKER_HOST for a remote daemon.
func TestRunKeepsTheRestOfTheEnvironment(t *testing.T) {
	t.Setenv("HOSTVEIL_ENV_PROBE", "kept")
	out, err := DefaultRunner{}.Run(context.Background(), "sh", "-c", "echo \"$HOSTVEIL_ENV_PROBE:${PATH:+has-path}\"")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(out)); got != "kept:has-path" {
		t.Errorf("environment = %q, want the caller's variables intact", got)
	}
}
