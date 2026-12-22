package core

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
)

// Pruning runs on every checkpoint save, so a batch larger than the store's cap
// must not delete the restore points of its own first fixes. The size is
// above the cap.
func TestALargeBatchLeavesEveryFixRollbackable(t *testing.T) {
	const services = 250

	dir := t.TempDir()
	findings := make([]model.Finding, 0, services)
	for i := range services {
		path := filepath.Join(dir, fmt.Sprintf("compose-%03d.yml", i))
		if err := os.WriteFile(path, []byte("services:\n  app:\n    image: myapp\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		findings = append(findings, model.NewFinding(
			"compose.ds006", "Container does not set no-new-privileges",
			model.SeverityMedium, model.SourceCompose, model.RemediationAuto,
			model.WithService(fmt.Sprintf("app-%03d", i)),
			model.WithMetadata("file", path),
		))
	}

	r := fix.NewRegistry()
	r.Register("compose.ds006", func(f model.Finding) (fix.Fix, error) {
		return fix.Fix{
			Label: "add no-new-privileges",
			Kind:  model.RemediationAuto,
			Actions: []fix.Action{{
				Label: "harden the service", Benefit: "test benefit", Kind: fix.ActionEdit,
				Path: f.Metadata["file"],
				Transform: func(in []byte) ([]byte, error) {
					return append(in, []byte("    security_opt:\n      - no-new-privileges:true\n")...), nil
				},
			}},
		}, nil
	})

	store := history.NewStore(t.TempDir())
	e := New(Config{Fixes: r, Store: store})
	e.state.replace(model.Report{Findings: findings}, model.Delta{})

	out := e.ApplyBatch(context.Background(), findings)
	if len(out.Applied) != services {
		t.Fatalf("applied %d of %d fixes (failed: %v)", len(out.Applied), services, out.Failed)
	}

	cps, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(cps) != services {
		t.Fatalf("the batch applied %d fixes but left %d restore points; "+
			"%d fixes cannot be undone", services, len(cps), services-len(cps))
	}

	// List is newest first, so the last entry is the batch's first fix, which
	// pruning would remove first.
	oldest := cps[len(cps)-1]
	if _, err := e.Rollback(oldest.ID); err != nil {
		t.Fatalf("the batch's first fix does not roll back: %v", err)
	}
	data, err := os.ReadFile(oldest.Files[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "services:\n  app:\n    image: myapp\n" {
		t.Errorf("rollback left the file as %q", data)
	}
}

// "There is no fix for this" is a fact about the host, and a fix that cannot be
// built is a bug. Reported as skipped, the operator would never look.
func TestABatchReportsABrokenFixAsFailedNotSkipped(t *testing.T) {
	broken := fix.NewRegistry()
	broken.Register("compose.ds018", func(model.Finding) (fix.Fix, error) {
		return fix.Fix{}, errors.New("finding carries no 'port' evidence")
	})
	e := New(Config{Fixes: broken, Store: history.NewStore(t.TempDir())})

	f := model.NewFinding("compose.ds018", "exposed", model.SeverityHigh, model.SourceCompose,
		model.RemediationAuto, model.WithService("cache"))
	out := e.ApplyBatch(context.Background(), []model.Finding{f})

	if len(out.Skipped) != 0 {
		t.Errorf("a fix that failed to build was reported as skipped: %v", out.Skipped)
	}
	wantKey := f.ID + " (" + f.Service + ")"
	if msg, ok := out.Failed[wantKey]; !ok {
		t.Errorf("Failed does not mention %s: %+v", wantKey, out)
	} else if !strings.Contains(msg, "port") {
		t.Errorf("the failure does not carry the builder's reason: %q", msg)
	}
}

func TestBatchFailedKeysDoNotCollideAcrossServices(t *testing.T) {
	broken := fix.NewRegistry()
	broken.Register("compose.ds018", func(f model.Finding) (fix.Fix, error) {
		return fix.Fix{}, errors.New("broken for " + f.Service)
	})
	e := New(Config{Fixes: broken, Store: history.NewStore(t.TempDir())})

	f1 := model.NewFinding("compose.ds018", "exposed", model.SeverityHigh, model.SourceCompose,
		model.RemediationAuto, model.WithService("web"))
	f2 := model.NewFinding("compose.ds018", "exposed", model.SeverityHigh, model.SourceCompose,
		model.RemediationAuto, model.WithService("worker"))
	out := e.ApplyBatch(context.Background(), []model.Finding{f1, f2})

	if len(out.Failed) != 2 {
		t.Fatalf("len(out.Failed) = %d, want 2: %+v", len(out.Failed), out.Failed)
	}
	if !strings.Contains(out.Failed["compose.ds018 (web)"], "web") {
		t.Errorf("missing web failure: %+v", out.Failed)
	}
	if !strings.Contains(out.Failed["compose.ds018 (worker)"], "worker") {
		t.Errorf("missing worker failure: %+v", out.Failed)
	}
}
