package main

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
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
