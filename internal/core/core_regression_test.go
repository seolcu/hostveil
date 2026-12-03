package core

import (
	"context"
	"encoding/json"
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

func TestScanFindingsMarshalsEmptyArrayNotNull(t *testing.T) {
	reg := check.NewRegistry(regressionChecker{src: model.SourceSSH})
	e := New(Config{Registry: reg, Store: history.NewStore(t.TempDir()), Runner: &restartRunner{}})

	rep := e.Scan(context.Background(), nil)
	data, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"findings":null`) {
		t.Errorf("JSON emitted null findings: %s", data)
	}
	if !strings.Contains(string(data), `"findings":[]`) {
		t.Errorf("JSON did not emit empty findings array: %s", data)
	}
}

func TestRescoreKeepsUnaskedOptInAxesOutAndUnmarkClearsActivation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "compose.yml")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := model.NewFinding("compose.ds018", "exposed", model.SeverityHigh, model.SourceCompose, model.RemediationAuto, model.WithService("app"))
	fixes := fix.NewRegistry()
	fixes.Register("compose.ds018", func(model.Finding) (fix.Fix, error) {
		return fix.Fix{Label: "fix", Kind: model.RemediationAuto, Actions: []fix.Action{{
			Label:         "fix",
			Benefit:       "b",
			Kind:          fix.ActionEdit,
			Path:          path,
			Transform:     func([]byte) ([]byte, error) { return []byte("new\n"), nil },
			TakesEffectOn: "recreate",
			Activate:      [][]string{{"docker", "compose", "-f", path, "up", "-d", "app"}},
		}}}, nil
	})
	e := New(Config{
		Registry: check.NewRegistry(regressionChecker{src: model.SourceCompose, findings: []model.Finding{f}}),
		Fixes:    fixes,
		Store:    history.NewStore(t.TempDir()),
		Runner:   &restartRunner{},
	})
	e.Scan(context.Background(), nil)

	out, err := e.ApplyFix(context.Background(), f, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, ax := range out.NewScore.Axes {
		if ax.Source.OptIn() {
			t.Errorf("rescore leaked unasked opt-in axis %s", ax.Source)
		}
	}
	if plan := e.PendingActivation(); plan.Fixes != 1 {
		t.Fatalf("expected 1 pending activation, got %+v", plan)
	}
	rb, err := e.Rollback(out.CheckpointID)
	if err != nil {
		t.Fatal(err)
	}
	for _, ax := range rb.NewScore.Axes {
		if ax.Source.OptIn() {
			t.Errorf("rollback rescore leaked unasked opt-in axis %s", ax.Source)
		}
	}
	if plan := e.PendingActivation(); plan.Fixes != 0 {
		t.Errorf("rollback left stale activation behind: %+v", plan)
	}
}

func TestApplyEditDiscardsCheckpointWhenMkdirAllFails(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(blocker, "nested", "dropin.conf")

	store := history.NewStore(t.TempDir())
	fixes := fix.NewRegistry()
	fixes.Register("systemd.dropin", func(model.Finding) (fix.Fix, error) {
		return fix.Fix{Label: "dropin", Kind: model.RemediationAuto, Actions: []fix.Action{{
			Label:           "dropin",
			Benefit:         "b",
			Kind:            fix.ActionEdit,
			Path:            target,
			CreateIfMissing: true,
			Transform:       func([]byte) ([]byte, error) { return []byte("[Service]\n"), nil },
		}}}, nil
	})
	e := New(Config{Fixes: fixes, Store: store})
	f := model.NewFinding("systemd.dropin", "t", model.SeverityMedium, model.SourceSystemd, model.RemediationAuto)

	if _, err := e.ApplyFix(context.Background(), f, 0); err == nil {
		t.Fatal("expected MkdirAll failure")
	}
	cps, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(cps) != 0 {
		t.Errorf("failed MkdirAll left %d orphan checkpoint(s) behind", len(cps))
	}
}

type jsonValidatingRunner struct{}

func (jsonValidatingRunner) LookPath(name string) (string, error) { return "/usr/bin/" + name, nil }

func (jsonValidatingRunner) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	p := args[len(args)-1]
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var v map[string]any
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, errors.New("invalid json: " + err.Error())
	}
	return nil, nil
}

func TestRunEditValidatorUsesEmptyJSONObjectBaselineWhenCreatingJSON(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "daemon.json")
	fixes := fix.NewRegistry()
	fixes.Register("dockerd.icc", func(model.Finding) (fix.Fix, error) {
		return fix.Fix{Label: "icc", Kind: model.RemediationAuto, Actions: []fix.Action{{
			Label:           "icc",
			Benefit:         "b",
			Kind:            fix.ActionEdit,
			Path:            target,
			CreateIfMissing: true,
			Transform:       func([]byte) ([]byte, error) { return []byte("{bad json"), nil },
			VerifyCmd:       []string{"dockerd", "--validate", "--config-file", fix.VerifyPathToken},
		}}}, nil
	})
	e := New(Config{Fixes: fixes, Store: history.NewStore(t.TempDir()), Runner: jsonValidatingRunner{}})
	f := model.NewFinding("dockerd.icc", "t", model.SeverityMedium, model.SourceDockerd, model.RemediationAuto)

	_, err := e.ApplyFix(context.Background(), f, 0)
	if err == nil || !strings.Contains(err.Error(), "rejects the file") {
		t.Fatalf("expected validator rejection for malformed created JSON, got %v", err)
	}
	if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
		t.Errorf("rejected file should not have been written")
	}
}

func TestApplyModeDiscardsCheckpointWhenFirstChangeFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can chown to any uid; this test requires an unprivileged EPERM")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "file.conf")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	rootUID := 0
	store := history.NewStore(t.TempDir())
	fixes := fix.NewRegistry()
	fixes.Register("fileperms.owner", func(model.Finding) (fix.Fix, error) {
		return fix.Fix{Label: "owner", Kind: model.RemediationAuto, Actions: []fix.Action{{
			Label:    "owner",
			Benefit:  "b",
			Kind:     fix.ActionMode,
			Paths:    []string{target},
			Mode:     func(m os.FileMode) os.FileMode { return m },
			ChownUID: &rootUID,
		}}}, nil
	})
	e := New(Config{Fixes: fixes, Store: store})
	f := model.NewFinding("fileperms.owner", "t", model.SeverityMedium, model.SourceFilePerms, model.RemediationAuto)

	_, err := e.ApplyFix(context.Background(), f, 0)
	if err == nil {
		t.Fatal("expected chown EPERM")
	}
	if strings.Contains(err.Error(), "0 of 1 paths were already changed") {
		t.Errorf("error claimed partial change when nothing changed: %v", err)
	}
	cps, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(cps) != 0 {
		t.Errorf("checkpoint should be discarded when 0 paths changed, got %d", len(cps))
	}
}

type regressionChecker struct {
	src      model.Source
	findings []model.Finding
}

func (s regressionChecker) Source() model.Source                                   { return s.src }
func (s regressionChecker) Available(context.Context, platform.Env) (bool, string) { return true, "" }
func (s regressionChecker) Check(context.Context, platform.Env) ([]model.Finding, error) {
	return s.findings, nil
}
