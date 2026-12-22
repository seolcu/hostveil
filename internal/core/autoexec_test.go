package core

import (
	"context"
	"testing"

	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
)

// An exec action writes no checkpoint, so as Auto `fix --all` would run it as
// root with no way to undo it. A checker that declares Auto for a finding whose
// fix is exec must not be enough to allow that.
func TestAnExecFixIsNeverClassifiedAuto(t *testing.T) {
	r := fix.NewRegistry()
	r.Register("updates.disabled", func(model.Finding) (fix.Fix, error) {
		return fix.Fix{
			Label: "Enable automatic security updates",
			Kind:  model.RemediationAuto, // one action: Auto *shape*
			Actions: []fix.Action{{
				Label:    "Install and enable unattended-upgrades",
				Benefit:  "test benefit",
				Kind:     fix.ActionExec,
				Commands: [][]string{{"apt-get", "install", "-y", "unattended-upgrades"}},
			}},
		}, nil
	})
	e := New(Config{Fixes: r, Store: history.NewStore(t.TempDir())})

	findings := []model.Finding{model.NewFinding(
		"updates.disabled", "Automatic security updates are not enabled",
		model.SeverityMedium, model.SourceUpdates, model.RemediationAuto)}

	e.classify(findings)

	if findings[0].Remediation == model.RemediationAuto {
		t.Fatal("a fix that runs a command was classified Auto: `fix --all` " +
			"would execute it unattended, as root, with no checkpoint to undo it")
	}
	if !findings[0].Remediation.IsFixable() {
		t.Errorf("the fix was demoted past Review to %v; it is still applicable "+
			"with a human approving it", findings[0].Remediation)
	}

	out := e.ApplyBatch(context.Background(), findings)
	if len(out.Applied) != 0 {
		t.Errorf("`fix --all` applied an exec fix: %v", out.Applied)
	}
}
