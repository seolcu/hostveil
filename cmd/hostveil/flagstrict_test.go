package main

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/core"
)

// captureStderr mirrors captureStdout for the stream usage errors go to.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	fn()
	w.Close()
	os.Stderr = orig
	return <-done
}

// A flag that is accepted and ignored leaves the user believing it did something,
// so an unknown one exits 2.
func TestCommandsRejectFlagsTheyDoNotAccept(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"history rejects an unknown flag", []string{"--json"}, ""},
		{"history rejects a plausible one", []string{"--limit", "5"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out := runCmd(t, func() int { return cmdHistory(context.Background(), tc.args) })
			if code != 2 {
				t.Errorf("exit %d, want 2 (usage error); output:\n%s", code, out)
			}
		})
	}
}

// --all names no single finding, and an Auto fix has exactly one action, so
// neither flag can apply.
func TestFixAllRejectsSingleFindingFlags(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"with --service", []string{"--all", "--service", "cache"}},
		{"with --action", []string{"--all", "--action", "1"}},
		{"with both", []string{"--all", "--service", "cache", "--action", "0"}},
		{"with a finding id", []string{"compose.ds018", "--all"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOSTVEIL_NO_SUDO", "1")
			var code int
			msg := captureStderr(t, func() {
				code = cmdFix(context.Background(), tc.args)
			})
			if code != 2 {
				t.Errorf("exit %d, want 2 (usage error); stderr:\n%s", code, msg)
			}
			if !strings.Contains(msg, "--all") {
				t.Errorf("the error does not mention --all, so it does not say what the conflict is:\n%s", msg)
			}
		})
	}
}

func TestHistoryHelpExitsZero(t *testing.T) {
	for _, arg := range []string{"-h", "--help"} {
		code, _ := runCmd(t, func() int { return cmdHistory(context.Background(), []string{arg}) })
		if code != 0 {
			t.Errorf("hostveil history %s exited %d, want 0", arg, code)
		}
	}
}

// The flag package stops at the first positional argument, so accepting an extra
// one would also ignore every flag after it: `update now --check` would install.
func TestCommandsRejectExtraArguments(t *testing.T) {
	t.Setenv("HOSTVEIL_NO_SUDO", "1")
	origEngine, origAI := newEngine, newEngineWithAI
	newEngine = func() *core.Engine { t.Error("the command went on to build an engine"); return nil }
	newEngineWithAI = func(bool) *core.Engine { return newEngine() }
	t.Cleanup(func() { newEngine, newEngineWithAI = origEngine, origAI })

	for _, args := range [][]string{
		{"scan", "ssh", "--json"},
		{"tui", "extra"},
		{"serve", "extra"},
		{"export", "--format", "json", "extra", "--output", "x"},
		{"history", "extra", "--scans"},
		{"diagnostics", "extra", "--output", "x"},
		{"update", "now", "--check"},
		{"uninstall", "extra"},
		{"fix", "ssh.rootlogin", "extra", "--yes"},
		{"fix", "--yes", "ssh.rootlogin", "--service", "x"},
		{"explain", "--ai", "ssh.rootlogin", "--service", "x"},
		{"rollback", "id", "extra", "--force"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var code int
			msg := captureStderr(t, func() { code = run(context.Background(), args) })
			if code != 2 || !strings.Contains(msg, "unexpected argument") {
				t.Errorf("exit %d, want 2 and the argument named; stderr:\n%s", code, msg)
			}
		})
	}
}

// help says which of these need a finding ID and which exclude one.
func TestExplainRejectsFlagsOfTheOtherForm(t *testing.T) {
	fixtureHost(t)
	for _, args := range [][]string{
		{"compose.ds018", "--only", "compose"},
		{"compose.ds018", "--skip", "ssh"},
		{"--service", "cache"},
	} {
		var code int
		msg := captureStderr(t, func() { code = cmdExplain(context.Background(), args) })
		if code != 2 || !strings.Contains(msg, "finding ID") {
			t.Errorf("explain %v: exit %d, want 2 and the reason; stderr:\n%s", args, code, msg)
		}
	}
}

func TestTUIWithoutATerminalFails(t *testing.T) {
	var code int
	_ = captureStderr(t, func() {
		code, _ = runCmd(t, func() int { return cmdTUI(context.Background(), nil) })
	})
	if code != 1 {
		t.Errorf("exit = %d, want 1, because nothing was opened", code)
	}
}
