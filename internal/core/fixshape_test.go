package core

import (
	"context"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
)

func shapeFinding() model.Finding {
	return model.NewFinding("sysctl.aslr", "ASLR disabled", model.SeverityHigh,
		model.SourceSysctl, model.RemediationAuto)
}

// shapeEngine wires one checker emitting one Auto finding, and one fix
// registration returning fx.
func shapeEngine(t *testing.T, fx fix.Fix) *Engine {
	t.Helper()
	r := fix.NewRegistry()
	r.Register("sysctl.aslr", func(model.Finding) (fix.Fix, error) { return fx, nil })
	return New(Config{
		Registry: check.NewRegistry(&stubChecker{src: model.SourceSysctl, findings: []model.Finding{shapeFinding()}}),
		Fixes:    r,
		Store:    history.NewStore(t.TempDir()),
	})
}

func TestMalformedFixIsDemotedNotOffered(t *testing.T) {
	for name, broken := range map[string]fix.Fix{
		"edit with no Transform": {
			Label: "x", Kind: model.RemediationAuto,
			Actions: []fix.Action{{Label: "x", Kind: fix.ActionEdit, Path: "/tmp/x"}},
		},
		"exec with no command": {
			Label: "x", Kind: model.RemediationAuto,
			Actions: []fix.Action{{Label: "x", Kind: fix.ActionExec}},
		},
		// ApplyBatch skips this, while every interface would count it as Auto.
		"auto with two actions": {
			Label: "x", Kind: model.RemediationAuto,
			Actions: []fix.Action{
				{Label: "a", Kind: fix.ActionEdit, Path: "/tmp/a", Transform: func(b []byte) ([]byte, error) { return b, nil }},
				{Label: "b", Kind: fix.ActionEdit, Path: "/tmp/b", Transform: func(b []byte) ([]byte, error) { return b, nil }},
			},
		},
		"review with one action": {
			Label: "x", Kind: model.RemediationReview,
			Actions: []fix.Action{
				{Label: "a", Kind: fix.ActionEdit, Path: "/tmp/a", Transform: func(b []byte) ([]byte, error) { return b, nil }},
			},
		},
		"mode change with no Mode function": {
			Label: "x", Kind: model.RemediationAuto,
			Actions: []fix.Action{{Label: "x", Kind: fix.ActionMode, Paths: []string{"/tmp/x"}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := shapeEngine(t, broken)
			r := e.Scan(context.Background(), nil)
			if len(r.Findings) != 1 {
				t.Fatalf("expected the one finding, got %d", len(r.Findings))
			}

			if got := r.Findings[0].Remediation; got != model.RemediationManual {
				t.Errorf("remediation = %v, want Manual; a fix whose shape contradicts its kind "+
					"must not reach a UI as a button", got)
			}
			if r.Findings[0].IsFixable() {
				t.Error("a malformed fix must not present the finding as fixable")
			}

			if _, err := e.PreviewFix(shapeFinding()); err == nil {
				t.Error("PreviewFix accepted a malformed fix")
			}
		})
	}
}

func TestWellFormedFixIsStillOffered(t *testing.T) {
	e := shapeEngine(t, fix.Fix{
		Label: "tighten it", Kind: model.RemediationAuto,
		Actions: []fix.Action{{
			Label: "tighten", Benefit: "test benefit", Kind: fix.ActionEdit, Path: "/tmp/ok",
			Transform: func(b []byte) ([]byte, error) { return b, nil },
		}},
	})
	r := e.Scan(context.Background(), nil)
	if len(r.Findings) != 1 {
		t.Fatalf("expected the one finding, got %d", len(r.Findings))
	}
	if got := r.Findings[0].Remediation; got != model.RemediationAuto {
		t.Errorf("remediation = %v, want Auto", got)
	}
}

func TestMalformedFixErrorNamesTheFinding(t *testing.T) {
	e := shapeEngine(t, fix.Fix{
		Label: "x", Kind: model.RemediationAuto,
		Actions: []fix.Action{{Label: "x", Kind: fix.ActionEdit, Path: "/tmp/x"}},
	})
	_, err := e.PreviewFix(shapeFinding())
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "sysctl.aslr") {
		t.Errorf("error %q does not name the finding whose fix is malformed", err)
	}
}
