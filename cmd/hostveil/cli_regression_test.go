package main

import (
	"context"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/core"
	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

func TestExplainAcceptsFindingIDAfterFlags(t *testing.T) {
	fixtureHost(t)
	code, out := runCmd(t, func() int {
		return cmdExplain(context.Background(), []string{"--ai=false", "compose.ds018"})
	})
	if code != 0 {
		t.Fatalf("exit = %d, want 0\n%s", code, out)
	}
	if !strings.Contains(out, "compose.ds018") && !strings.Contains(out, "Datastore") {
		t.Errorf("expected explanation for compose.ds018, got:\n%s", out)
	}
}

func TestExportRejectsBadFormatWithoutScanning(t *testing.T) {
	t.Setenv("HOSTVEIL_NO_SUDO", "1")
	orig := newEngine
	called := false
	newEngine = func() *core.Engine {
		called = true
		return orig()
	}
	t.Cleanup(func() { newEngine = orig })

	code, _ := runCmd(t, func() int {
		return cmdExport(context.Background(), []string{"--format", "yaml"})
	})
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if called {
		t.Error("export built an engine and scanned despite invalid --format")
	}
}

func TestFixRejectsReviewWithoutAll(t *testing.T) {
	t.Setenv("HOSTVEIL_NO_SUDO", "1")
	var code int
	errOut := captureStderr(t, func() {
		code = cmdFix(context.Background(), []string{"--review", "compose.ds018"})
	})
	if code != 2 {
		t.Fatalf("exit = %d, want 2; stderr=%s", code, errOut)
	}
	if !strings.Contains(errOut, "--review") {
		t.Errorf("expected --review error, got: %s", errOut)
	}
}

func TestFindFindingRequiresServiceWhenAmbiguous(t *testing.T) {
	rep := model.Report{
		Findings: []model.Finding{
			model.NewFinding("compose.ds018", "exposed", model.SeverityHigh, model.SourceCompose, model.RemediationAuto, model.WithService("redis")),
			model.NewFinding("compose.ds018", "exposed", model.SeverityHigh, model.SourceCompose, model.RemediationAuto, model.WithService("postgres")),
		},
	}
	_, err := findFinding(rep, "compose.ds018", "")
	if err == nil {
		t.Fatal("expected ambiguity error without --service")
	}
	if !strings.Contains(err.Error(), "postgres") || !strings.Contains(err.Error(), "redis") {
		t.Errorf("ambiguity error should list matching services, got: %v", err)
	}
	f, err := findFinding(rep, "compose.ds018", "redis")
	if err != nil || f.Service != "redis" {
		t.Fatalf("with --service redis: got (%+v, %v)", f, err)
	}
}

func TestPrintOutcomeRendersNAWhenScoreInapplicable(t *testing.T) {
	out := captureStdout(t, func() {
		printOutcome(model.FixOutcome{
			Success:  true,
			NewScore: model.ScoreBreakdown{Applicable: false},
		})
	})
	if !strings.Contains(out, "New security score: N/A") {
		t.Errorf("expected N/A score, got:\n%s", out)
	}
	if strings.Contains(out, "0/100") {
		t.Errorf("inapplicable score rendered as 0/100:\n%s", out)
	}
}

func TestAIContextHandlesDoubleDashAndRejectsExtraArgs(t *testing.T) {
	fixtureHost(t)
	code, out := runCmd(t, func() int {
		return cmdAIContext(context.Background(), []string{"--", "-starts-with-dash"})
	})
	if code != 0 || !strings.Contains(out, "-starts-with-dash") {
		t.Fatalf("double-dash text failed: code=%d out=%s", code, out)
	}

	for _, bad := range [][]string{
		{"one", "two"},
		{"--", "one", "two"},
	} {
		code, _ := runCmd(t, func() int {
			return cmdAIContext(context.Background(), bad)
		})
		if code != 2 {
			t.Errorf("args %v: exit = %d, want 2", bad, code)
		}
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:8787", true},
		{"127.0.0.2:8787", true},
		{"[::1]:8787", true},
		{"localhost:8787", true},
		{"LOCALHOST:8787", true},
		{"0.0.0.0:8787", false},
		{"192.168.1.10:8787", false},
		{"127.0.0.1.evil.com:8787", false},
		{"localhost.evil.com:8787", false},
		{"not-a-host-port", false},
	} {
		if got := isLoopbackAddr(tc.addr); got != tc.want {
			t.Errorf("isLoopbackAddr(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestTriageSubcommandHelpAndSameFilesystem(t *testing.T) {
	for _, sub := range []string{"verify", "analyze"} {
		for _, flag := range []string{"-h", "--help"} {
			code, out := runCmd(t, func() int {
				return cmdTriage(context.Background(), []string{sub, flag})
			})
			if code != 0 {
				t.Errorf("triage %s %s: exit = %d, want 0 (out=%s)", sub, flag, code, out)
			}
			if !strings.Contains(out, "usage: hostveil triage "+sub) {
				t.Errorf("triage %s %s: unexpected usage %q", sub, flag, out)
			}
		}
	}
	if !sameFilesystem("/definitely-nonexistent-hostveil-triage-path", "/") {
		t.Error("non-existent path directly under / should share filesystem with /")
	}
}

type cancellingChecker struct {
	cancel func()
	f      model.Finding
}

func (c cancellingChecker) Source() model.Source                                   { return c.f.Source }
func (c cancellingChecker) Available(context.Context, platform.Env) (bool, string) { return true, "" }
func (c cancellingChecker) Check(context.Context, platform.Env) ([]model.Finding, error) {
	c.cancel()
	return []model.Finding{c.f}, nil
}

func TestFixAllInterruptedDoesNotPrintCheckmark(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	f := model.NewFinding("ssh.rootlogin", "root", model.SeverityHigh, model.SourceSSH, model.RemediationAuto)
	reg := fix.NewRegistry()
	reg.Register("ssh.rootlogin", func(model.Finding) (fix.Fix, error) {
		return fix.Fix{Label: "fix", Kind: model.RemediationAuto, Actions: []fix.Action{{
			Label:     "fix",
			Benefit:   "b",
			Kind:      fix.ActionEdit,
			Path:      "/nonexistent",
			Transform: func(b []byte) ([]byte, error) { return b, nil },
		}}}, nil
	})
	orig := newEngine
	newEngine = func() *core.Engine {
		return core.New(core.Config{
			Registry: check.NewRegistry(cancellingChecker{cancel: cancel, f: f}),
			Fixes:    reg,
			Store:    history.NewStore(t.TempDir()),
		})
	}
	t.Cleanup(func() { newEngine = orig })

	code, out := runCmd(t, func() int {
		return cmdFix(ctx, []string{"--all", "--yes"})
	})
	if code != 1 {
		t.Fatalf("interrupted batch exit = %d, want 1\n%s", code, out)
	}
	if strings.Contains(out, "✓") {
		t.Errorf("interrupted batch printed a checkmark:\n%s", out)
	}
	if !strings.Contains(out, "Interrupted") {
		t.Errorf("interrupted batch did not report interruption:\n%s", out)
	}
}
