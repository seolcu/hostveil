package core

import (
	"testing"

	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
)

// registryOf registers one Auto-shaped fix under id. It has to pass fix.Validate,
// or classify would treat it as a fix that failed to build and the resolution
// rule would not run.
func registryOf(id string, a fix.Action) *fix.Registry {
	r := fix.NewRegistry()
	r.Register(id, func(model.Finding) (fix.Fix, error) {
		return fix.Fix{Label: "Fix the thing", Kind: model.RemediationAuto, Actions: []fix.Action{a}}, nil
	})
	return r
}

func editAction() fix.Action {
	return fix.Action{
		Label:     "Edit the file",
		Benefit:   "test benefit",
		Kind:      fix.ActionEdit,
		Path:      "/nonexistent/hostveil-classify-test",
		Transform: func(in []byte) ([]byte, error) { return in, nil },
	}
}

func execAction() fix.Action {
	return fix.Action{
		Label:    "Run the thing",
		Benefit:  "test benefit",
		Kind:     fix.ActionExec,
		Commands: [][]string{{"true"}},
	}
}

// The registry decides whether a fix exists, and the checker how much judgment
// applying it needs. A CVE with no upstream patch stays Unavailable even where
// a builder matches its ID, and a checker with no opinion defers to the fix.
func TestTheStricterKindWinsOverARegisteredAutoFix(t *testing.T) {
	for declared, want := range map[model.RemediationKind]model.RemediationKind{
		model.RemediationUnset:       model.RemediationAuto,
		model.RemediationManual:      model.RemediationManual,
		model.RemediationUnavailable: model.RemediationUnavailable,
	} {
		e := New(Config{Fixes: registryOf("ssh.rootlogin", editAction()), Store: history.NewStore(t.TempDir())})
		findings := []model.Finding{{
			ID: "ssh.rootlogin", Title: "t", Severity: model.SeverityHigh,
			Source: model.SourceSSH, Remediation: declared,
		}}
		e.classify(findings)
		if got := findings[0].Remediation; got != want {
			t.Errorf("checker declared %v, registry shaped Auto, classify said %v, want %v", declared, got, want)
		}
	}
}

// A preview labelled Auto for a finding listed as Review would tell the user that
// a command with no rollback is safe unattended.
func TestPreviewReportsTheSameKindTheFindingCarries(t *testing.T) {
	e := New(Config{Fixes: registryOf("updates.disabled", execAction()), Store: history.NewStore(t.TempDir())})

	findings := []model.Finding{model.NewFinding(
		"updates.disabled", "Automatic security updates are not enabled",
		model.SeverityMedium, model.SourceUpdates, model.RemediationAuto)}
	e.classify(findings)

	p, err := e.PreviewFix(findings[0])
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if p.Kind != findings[0].Remediation {
		t.Errorf("finding is %v but its preview says %v", findings[0].Remediation, p.Kind)
	}
	if p.Kind == model.RemediationAuto {
		t.Error("a preview of a command that cannot be rolled back is labelled Auto")
	}
}

// A container started with `docker run` has no compose file to edit. fix.WhyNoFix
// has nothing for an ID that has a fix, so it must not replace the checker's own
// reason with an empty one.
func TestAFindingKeepsTheReasonItsCheckerGave(t *testing.T) {
	e := New(Config{Fixes: registryOf("compose.ds018", editAction()), Store: history.NewStore(t.TempDir())})

	own := "This container was started with `docker run`, so there is no file to edit."
	f := model.NewFinding("compose.ds018", "exposed", model.SeverityHigh, model.SourceCompose,
		model.RemediationManual, model.WithService("db"))
	f.WhyNoFix = own

	findings := []model.Finding{f}
	e.classify(findings)

	if findings[0].WhyNoFix != own {
		t.Errorf("the checker's reason was replaced with %q", findings[0].WhyNoFix)
	}
}

func TestAFindingWithNoReasonStillGetsTheRegistrys(t *testing.T) {
	e := New(Config{Fixes: fix.Default(), Store: history.NewStore(t.TempDir())})
	f := model.NewFinding("compose.ds012", "no healthcheck", model.SeverityLow, model.SourceCompose,
		model.RemediationManual, model.WithService("web"))

	findings := []model.Finding{f}
	e.classify(findings)

	if findings[0].WhyNoFix == "" {
		t.Error("a declined finding with no reason of its own was left with none")
	}
}

// The finding shows the trade-off of the action a batch would apply.
func TestClassifySetsBenefitAndSideEffectFromTheRecommendation(t *testing.T) {
	a := fix.Action{
		Label:     "Do the thing",
		Benefit:   "Fast patches on a self-hosted box.",
		Warning:   "Risky on a stable one.",
		Kind:      fix.ActionEdit,
		Path:      "/nonexistent/hostveil-classify-test",
		Transform: func(in []byte) ([]byte, error) { return in, nil },
	}
	e := New(Config{Fixes: registryOf("compose.ds018", a), Store: history.NewStore(t.TempDir())})
	f := model.NewFinding("compose.ds018", "exposed", model.SeverityHigh, model.SourceCompose,
		model.RemediationAuto, model.WithService("db"))

	findings := []model.Finding{f}
	e.classify(findings)

	if findings[0].FixBenefit != a.Benefit {
		t.Errorf("FixBenefit = %q, want %q", findings[0].FixBenefit, a.Benefit)
	}
	if findings[0].FixSideEffect != a.Warning {
		t.Errorf("FixSideEffect = %q, want %q", findings[0].FixSideEffect, a.Warning)
	}
}

func TestClassifyLeavesBenefitAndSideEffectEmptyWhenUnfixable(t *testing.T) {
	e := New(Config{Fixes: fix.Default(), Store: history.NewStore(t.TempDir())})
	f := model.NewFinding("compose.ds012", "no healthcheck", model.SeverityLow, model.SourceCompose,
		model.RemediationManual, model.WithService("web"))

	findings := []model.Finding{f}
	e.classify(findings)

	if findings[0].FixBenefit != "" || findings[0].FixSideEffect != "" {
		t.Errorf("unfixable finding carries FixBenefit=%q FixSideEffect=%q, want both empty",
			findings[0].FixBenefit, findings[0].FixSideEffect)
	}
}
