package core

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

// The plain batch must refuse Review fixes, which need a person, and the reviewed
// batch applies them because the caller accepted that.
func TestTheReviewedBatchAppliesWhatThePlainOneRefuses(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	orig := "services:\n  app:\n    image: myapp\n"
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := fixEngine(t)

	auto := model.NewFinding("compose.ds006", "nnp", model.SeverityMedium, model.SourceCompose,
		model.RemediationAuto, model.WithService("app"), model.WithMetadata("file", path))
	// A memory limit is Review because the number depends on the workload.
	review := model.NewFinding("compose.ds010", "no memory limit", model.SeverityLow, model.SourceCompose,
		model.RemediationReview, model.WithService("app"), model.WithMetadata("file", path))
	manual := model.NewFinding("compose.ds001", "priv", model.SeverityHigh, model.SourceCompose,
		model.RemediationManual, model.WithService("app"), model.WithMetadata("file", path))

	plain := engine.ApplyBatch(context.Background(), []model.Finding{auto, review, manual})
	if len(plain.Applied) != 1 || plain.Applied[0] != "compose.ds006" {
		t.Errorf("the plain batch applied %v, want only the Auto fix", plain.Applied)
	}
	if !slices.Contains(plain.Skipped, "compose.ds010") {
		t.Errorf("the plain batch did not skip the Review fix: %v", plain.Skipped)
	}

	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	reviewed := engine.ApplyBatchWithReviewed(context.Background(), []model.Finding{auto, review, manual})
	if !slices.Contains(reviewed.Applied, "compose.ds006") || !slices.Contains(reviewed.Applied, "compose.ds010") {
		t.Errorf("the reviewed batch applied %v, want both the Auto and the Review fix", reviewed.Applied)
	}
	if !slices.Contains(reviewed.Skipped, "compose.ds001") {
		t.Errorf("the reviewed batch did not skip the Manual finding: %v", reviewed.Skipped)
	}
	after, _ := os.ReadFile(path)
	for _, want := range []string{"no-new-privileges", "mem_limit"} {
		if !strings.Contains(string(after), want) {
			t.Errorf("%q is not in the file the reviewed batch wrote:\n%s", want, after)
		}
	}
}

// These fixes can break a service that set something intentionally. They are
// offered for somebody who reads the warning, and in a batch no one does.
func TestTheReviewedBatchLeavesIndividualOnlyFixesAlone(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	orig := "services:\n  app:\n    image: myapp\n    privileged: true\n"
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := fixEngine(t)
	priv := model.NewFinding("compose.ds001", "priv", model.SeverityHigh, model.SourceCompose,
		model.RemediationReview, model.WithService("app"), model.WithMetadata("file", path))

	findings := []model.Finding{priv}
	engine.classify(findings)
	if findings[0].Remediation != model.RemediationReview || !findings[0].IndividualOnly {
		t.Fatalf("classified as %v individual=%v, want Review and individual-only",
			findings[0].Remediation, findings[0].IndividualOnly)
	}

	out := engine.ApplyBatchWithReviewed(context.Background(), findings)
	if !slices.Contains(out.Skipped, "compose.ds001") || len(out.Applied) != 0 {
		t.Errorf("the reviewed batch applied %v and skipped %v; it must skip an individual-only fix",
			out.Applied, out.Skipped)
	}
	if got, _ := os.ReadFile(path); string(got) != orig {
		t.Fatalf("the reviewed batch changed the file:\n%s", got)
	}

	if _, err := engine.ApplyFix(context.Background(), findings[0], 0); err != nil {
		t.Fatalf("applying it on its own: %v", err)
	}
	if got, _ := os.ReadFile(path); strings.Contains(string(got), "privileged") {
		t.Errorf("privileged is still in the file after applying the fix on its own:\n%s", got)
	}
}
