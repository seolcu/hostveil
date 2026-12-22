package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

// ApplyOne must follow ApplyBatch's eligibility rule and skip the re-check, or
// the dashboard's per-item loop and a batch would disagree.
func TestApplyOneAppliesAnEligibleAutoFinding(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	if err := os.WriteFile(path, []byte("services:\n  app:\n    image: myapp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := fixEngine(t)
	f := model.NewFinding("compose.ds006", "nnp", model.SeverityMedium, model.SourceCompose,
		model.RemediationAuto, model.WithService("app"), model.WithMetadata("file", path))

	out, eligible, err := engine.ApplyOne(context.Background(), f, false)
	if err != nil {
		t.Fatalf("ApplyOne: %v", err)
	}
	if !eligible {
		t.Fatal("an unfixed Auto finding was reported ineligible")
	}
	if !out.Success {
		t.Errorf("outcome.Success = false, want true")
	}
	if out.Verified != model.VerifyNotRun || out.VerifyMessage != "" {
		t.Errorf("ApplyOne ran a verify step (Verified=%v, VerifyMessage=%q); "+
			"that is ApplyFix's job, and doing it here defeats the purpose of a "+
			"per-item loop that must not re-run a domain checker per finding",
			out.Verified, out.VerifyMessage)
	}
}

// Applying it again would write a checkpoint for a file that has not changed.
func TestApplyOneSkipsAnAlreadyFixedFinding(t *testing.T) {
	engine := fixEngine(t)
	f := model.NewFinding("compose.ds006", "nnp", model.SeverityMedium, model.SourceCompose,
		model.RemediationAuto, model.WithService("app"))
	f.Fixed = true

	out, eligible, err := engine.ApplyOne(context.Background(), f, false)
	if err != nil {
		t.Fatalf("ApplyOne: %v", err)
	}
	if eligible {
		t.Error("an already-fixed finding was reported eligible")
	}
	if out.Success {
		t.Error("an already-fixed finding was reported applied")
	}
}

func TestApplyOneSkipsManual(t *testing.T) {
	engine := fixEngine(t)
	f := model.NewFinding("compose.ds001", "priv", model.SeverityHigh, model.SourceCompose,
		model.RemediationManual, model.WithService("app"))

	if _, eligible, err := engine.ApplyOne(context.Background(), f, false); err != nil || eligible {
		t.Errorf("ApplyOne(reviewed=false) on a Manual finding: eligible=%v err=%v, want false, nil", eligible, err)
	}
	if _, eligible, err := engine.ApplyOne(context.Background(), f, true); err != nil || eligible {
		t.Errorf("ApplyOne(reviewed=true) on a Manual finding: eligible=%v err=%v, want false, nil", eligible, err)
	}
}

func TestApplyOneReviewFindingNeedsReviewedFlag(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	if err := os.WriteFile(path, []byte("services:\n  app:\n    image: myapp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := fixEngine(t)
	f := model.NewFinding("compose.ds010", "no memory limit", model.SeverityLow, model.SourceCompose,
		model.RemediationReview, model.WithService("app"), model.WithMetadata("file", path))

	if _, eligible, err := engine.ApplyOne(context.Background(), f, false); err != nil || eligible {
		t.Errorf("ApplyOne(reviewed=false) on a Review finding: eligible=%v err=%v, want false, nil", eligible, err)
	}

	out, eligible, err := engine.ApplyOne(context.Background(), f, true)
	if err != nil {
		t.Fatalf("ApplyOne(reviewed=true): %v", err)
	}
	if !eligible || !out.Success {
		t.Errorf("ApplyOne(reviewed=true) on a Review finding: eligible=%v success=%v, want true, true", eligible, out.Success)
	}
}
