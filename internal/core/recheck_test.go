package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// stubChecker reports what a test tells it to.
type stubChecker struct {
	src      model.Source
	findings []model.Finding
	state    model.ScanState // zero value runs normally
	reason   string
}

func (c *stubChecker) Source() model.Source { return c.src }

func (c *stubChecker) Available(context.Context, platform.Env) (bool, string) {
	if c.state == model.ScanSkipped {
		return false, c.reason
	}
	return true, ""
}

func (c *stubChecker) Check(context.Context, platform.Env) ([]model.Finding, error) {
	switch c.state {
	case model.ScanError:
		return nil, errors.New(c.reason)
	case model.ScanDegraded:
		return c.findings, &check.PartialError{Reason: c.reason, Covered: 1, Total: 2}
	}
	return c.findings, nil
}

func recheckFinding() model.Finding {
	return model.NewFinding("fileperms.shadow", "World-readable /etc/shadow",
		model.SeverityHigh, model.SourceFilePerms, model.RemediationAuto)
}

// recheckEngine wires one edit fix and one checker that describes the host after
// it.
func recheckEngine(t *testing.T, after check.Checker) *Engine {
	t.Helper()
	path := filepath.Join(t.TempDir(), "target.conf")
	if err := os.WriteFile(path, []byte("original\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := fix.NewRegistry()
	r.Register("fileperms.shadow", func(model.Finding) (fix.Fix, error) {
		return fix.Fix{
			Label: "tighten it", Kind: model.RemediationAuto,
			Actions: []fix.Action{{
				Label: "tighten", Benefit: "test benefit", Kind: fix.ActionEdit, Path: path,
				Transform: func([]byte) ([]byte, error) { return []byte("fixed\n"), nil },
			}},
		}, nil
	})
	e := New(Config{Registry: check.NewRegistry(after), Fixes: r, Store: history.NewStore(t.TempDir())})
	e.state.current = model.Report{Findings: []model.Finding{recheckFinding()}}
	return e
}

func TestApplyConfirmsTheFindingIsGone(t *testing.T) {
	e := recheckEngine(t, &stubChecker{src: model.SourceFilePerms})

	out, err := e.ApplyFix(context.Background(), recheckFinding(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if out.Verified != model.VerifyGone {
		t.Errorf("Verified = %v, want gone", out.Verified)
	}
	if out.VerifyMessage == "" {
		t.Error("nothing was said to the operator")
	}
}

// A persisted sysctl drop-in is correct while the kernel keeps the old value until
// the next boot, so a finding that is still there does not mean the fix failed.
func TestAStillPresentFindingIsReportedNotTreatedAsFailure(t *testing.T) {
	e := recheckEngine(t, &stubChecker{
		src: model.SourceFilePerms, findings: []model.Finding{recheckFinding()},
	})

	out, err := e.ApplyFix(context.Background(), recheckFinding(), 0)
	if err != nil {
		t.Fatalf("a still-present finding must not fail the apply: %v", err)
	}
	if !out.Success {
		t.Error("the apply reported failure; it succeeded and the finding merely persists")
	}
	if out.Verified != model.VerifyStillPresent {
		t.Errorf("Verified = %v, want still-present", out.Verified)
	}
	if out.CheckpointID == "" {
		t.Error("no checkpoint; the change is real and must stay rollbackable")
	}
	cur, _ := e.Current()
	for _, f := range cur.Findings {
		if f.Key() == recheckFinding().Key() && !f.Fixed {
			t.Error("the finding was un-marked; verification must not change the Fixed decision")
		}
	}
	// The checker contradicts the credit, so the score has to take it back.
	if !out.Pending {
		t.Error("the checker still reports the finding and the score still counts the fix")
	}
	for _, f := range cur.Findings {
		if f.Key() == recheckFinding().Key() && !f.Active() {
			t.Error("a finding the checker still reports is not being charged in the score")
		}
	}
}

// A re-check that was skipped, failed or covered part of its ground says neither
// "still broken" nor "fixed".
func TestAnUnrunnableRecheckIsUnavailableNotAnAnswer(t *testing.T) {
	for name, state := range map[string]model.ScanState{
		"skipped":  model.ScanSkipped,
		"failed":   model.ScanError,
		"degraded": model.ScanDegraded,
	} {
		t.Run(name, func(t *testing.T) {
			e := recheckEngine(t, &stubChecker{
				src: model.SourceFilePerms, state: state, reason: "docker is unreachable",
			})
			out, err := e.ApplyFix(context.Background(), recheckFinding(), 0)
			if err != nil {
				t.Fatal(err)
			}
			if out.Verified != model.VerifyUnavailable {
				t.Errorf("Verified = %v, want unavailable", out.Verified)
			}
			if out.VerifyNote == "" {
				t.Error("no reason given for the failed re-check")
			}
			// Otherwise re-checking would score a host lower than `fix --all`, which
			// does not re-check.
			if out.Pending {
				t.Error("a re-check that established nothing was treated as evidence the fix is not in force")
			}
		})
	}
}

// countingChecker records how often the domain was re-examined.
type countingChecker struct {
	stubChecker
	calls int
}

func (c *countingChecker) Check(ctx context.Context, env platform.Env) ([]model.Finding, error) {
	c.calls++
	return c.stubChecker.Check(ctx, env)
}

// Twenty compose findings would mean inspecting every container twenty times.
func TestBatchDoesNotVerifyEachFix(t *testing.T) {
	c := &countingChecker{stubChecker: stubChecker{src: model.SourceFilePerms}}
	e := recheckEngine(t, c)

	out := e.ApplyBatch(context.Background(), []model.Finding{recheckFinding()})
	if len(out.Applied) != 1 {
		t.Fatalf("batch applied %v, failed %v", out.Applied, out.Failed)
	}
	if c.calls != 0 {
		t.Errorf("the batch re-ran the checker %d time(s); it must not verify per fix", c.calls)
	}
}

func TestVerifyWithNoCheckerForTheDomain(t *testing.T) {
	e := recheckEngine(t, &stubChecker{src: model.SourceSSH}) // a different domain

	out, err := e.ApplyFix(context.Background(), recheckFinding(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if out.Verified != model.VerifyUnavailable {
		t.Errorf("Verified = %v, want unavailable", out.Verified)
	}
}

// The still-present sentence must not read as a failure, since the change is most
// often correct and not yet in force.
func TestEveryVerificationResultHasAMessage(t *testing.T) {
	for _, v := range []model.FixVerification{
		model.VerifyGone, model.VerifyStillPresent, model.VerifyUnavailable,
	} {
		if v.Note("") == "" {
			t.Errorf("%v has no message", v)
		}
	}
	if got := model.VerifyNotRun.Note(""); got != "" {
		t.Errorf("not-run rendered %q; it must say nothing", got)
	}
	if got := model.VerifyStillPresent.Note("sshd"); !strings.Contains(got, "sshd") {
		t.Errorf("the still-present message drops the restart hint: %q", got)
	}
	if got := model.VerifyStillPresent.Note(""); strings.Contains(strings.ToLower(got), "failed") {
		t.Errorf("the still-present message reads as a failure: %q", got)
	}
}

// The compose checker reads the file the fix just edited, so it finds nothing
// while the container still publishes the port. Telling the operator the finding
// is gone would be a false confirmation.
func TestAnEditThatIsNotInForceYetIsNotReportedAsGone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "docker-compose.yml")
	if err := os.WriteFile(path, []byte("original\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := fix.NewRegistry()
	r.Register("fileperms.shadow", func(model.Finding) (fix.Fix, error) {
		return fix.Fix{
			Label: "edit the file", Kind: model.RemediationAuto,
			Actions: []fix.Action{{
				Label: "edit", Benefit: "test benefit", Kind: fix.ActionEdit, Path: path,
				TakesEffectOn: "`docker compose up -d redis`",
				Transform:     func([]byte) ([]byte, error) { return []byte("fixed\n"), nil },
			}},
		}, nil
	})
	e := New(Config{Registry: check.NewRegistry(&stubChecker{src: model.SourceFilePerms}),
		Fixes: r, Store: history.NewStore(t.TempDir())})
	e.state.current = model.Report{Findings: []model.Finding{recheckFinding()}}

	out, err := e.ApplyFix(context.Background(), recheckFinding(), 0)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if out.Verified != model.VerifyPending {
		t.Errorf("Verified = %v, want pending: the checker read the file the fix just wrote, which says the file is correct and nothing about the host",
			out.Verified)
	}
	if !strings.Contains(out.VerifyMessage, "takes effect after") &&
		!strings.Contains(out.VerifyMessage, "old settings") {
		t.Errorf("the message does not say the change is not in force: %q", out.VerifyMessage)
	}
}
