package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	composecheck "github.com/seolcu/hostveil/internal/check/compose"
	cvecheck "github.com/seolcu/hostveil/internal/check/cve"
	filepermscheck "github.com/seolcu/hostveil/internal/check/fileperms"
	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
)

// fakeRunner scripts LookPath and Run, so the compose checker runs end to end
// without a Docker daemon.
type fakeRunner struct {
	present    map[string]bool
	lsJSON     string
	daemonDown bool
}

func (f fakeRunner) LookPath(name string) (string, error) {
	if f.present[name] {
		return "/usr/bin/" + name, nil
	}
	return "", errors.New("not found")
}

func (f fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	switch {
	case name == "docker" && strings.Join(args, " ") == "compose ls --all --format json":
		return []byte(f.lsJSON), nil
	case name == "docker" && strings.Join(args, " ") == "version --format {{.Server.Version}}":
		if f.daemonDown {
			return nil, errors.New("Cannot connect to the Docker daemon at unix:///var/run/docker.sock")
		}
		return []byte("27.0.3\n"), nil
	}
	return nil, errors.New("unexpected command: " + name + " " + strings.Join(args, " "))
}

func TestEngineScanEndToEnd(t *testing.T) {
	dir := t.TempDir()
	composePath := filepath.Join(dir, "docker-compose.yml")
	compose := `services:
  cache:
    image: redis:7
    ports:
      - "6379:6379"
  app:
    image: myapp
    privileged: true
`
	if err := os.WriteFile(composePath, []byte(compose), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := fakeRunner{
		present: map[string]bool{"docker": true},
		lsJSON:  `[{"Name":"myproject","ConfigFiles":"` + composePath + `"}]`,
	}
	engine := New(Config{
		Registry: check.NewRegistry(composecheck.New()),
		Runner:   runner,
	})

	report := engine.Scan(context.Background(), nil)

	ids := map[string]bool{}
	for _, f := range report.Findings {
		ids[f.ID] = true
		if f.Validate() != nil {
			t.Errorf("invalid finding reached report: %+v", f)
		}
	}
	if !ids["compose.ds018"] {
		t.Error("expected exposed-datastore finding")
	}
	if !ids["compose.ds001"] {
		t.Error("expected privileged finding")
	}

	var containerApplicable bool
	for _, ax := range report.Score.Axes {
		if ax.Source == model.SourceCompose {
			containerApplicable = ax.Applicable
		}
	}
	if !containerApplicable {
		t.Error("container axis should be applicable after a compose scan ran")
	}
	if report.Score.Overall >= 100 {
		t.Errorf("score should be reduced, got %d", report.Score.Overall)
	}

	if len(report.Findings) >= 2 && report.Findings[0].Severity > report.Findings[1].Severity {
		t.Error("findings not sorted by severity")
	}

	if cur, ran := engine.Current(); !ran || len(cur.Findings) != len(report.Findings) {
		t.Error("Current() did not return the stored report")
	}
}

// As a baseline, a partial scan would make the next full scan report every finding
// of the skipped domains as new. The unselected axes must come out N/A.
func TestPartialScanIsNotPersistedAndExcludesUnselectedAxes(t *testing.T) {
	dir := t.TempDir()
	composePath := filepath.Join(dir, "docker-compose.yml")
	if err := os.WriteFile(composePath, []byte("services:\n  app:\n    image: myapp\n    privileged: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := fakeRunner{
		present: map[string]bool{"docker": true},
		lsJSON:  `[{"Name":"p","ConfigFiles":"` + composePath + `"}]`,
	}
	store := history.NewStore(t.TempDir())
	engine := New(Config{
		Registry: check.NewRegistry(composecheck.New(), filepermscheck.New()),
		Runner:   runner,
		Store:    store,
	})

	report := engine.ScanWith(context.Background(), nil, ScanOptions{Only: []model.Source{model.SourceCompose}})

	for _, ax := range report.Score.Axes {
		switch ax.Source {
		case model.SourceCompose:
			if !ax.Applicable {
				t.Error("the selected axis should have been scanned and scored")
			}
		case model.SourceFilePerms:
			if ax.Applicable {
				t.Error("an unselected axis must be N/A, never scored as if it ran clean")
			}
		}
	}
	if len(report.Domains) != 1 {
		t.Errorf("only the selected domain should report, got %v", report.Domains)
	}
	if _, ok, err := store.LastReport(); err != nil || ok {
		t.Errorf("a partial scan must not be persisted (ok=%v, err=%v)", ok, err)
	}
	if cur, ran := engine.Current(); !ran || len(cur.Findings) != len(report.Findings) {
		t.Error("the in-memory current report should still be replaced so fix works")
	}

	engine.Scan(context.Background(), nil)
	if _, ok, _ := store.LastReport(); !ok {
		t.Error("a full scan should still be persisted")
	}
}

func TestEngineSkipsComposeWithoutDocker(t *testing.T) {
	engine := New(Config{
		Registry: check.NewRegistry(composecheck.New()),
		Runner:   fakeRunner{present: map[string]bool{}},
	})
	report := engine.Scan(context.Background(), nil)

	if len(report.Findings) != 0 {
		t.Errorf("expected no findings, got %d", len(report.Findings))
	}
	for _, d := range report.Domains {
		if d.Source == model.SourceCompose && d.State != model.ScanSkipped {
			t.Errorf("compose domain state = %v, want skipped", d.State)
		}
	}
	// Only the compose checker is registered, so skipping it leaves no axis.
	if report.Score.Applicable {
		t.Error("a report with every axis excluded must not claim an applicable score")
	}
}

// Without access to the Docker socket the CLI is still on PATH. The domains must
// not report Done and score 100 for a host they could not look at, and the reason
// must say what to do.
func TestEngineSkipsDockerDomainsWhenDaemonUnreachable(t *testing.T) {
	engine := New(Config{
		Registry: check.NewRegistry(composecheck.New(), cvecheck.New()),
		Runner: fakeRunner{
			present:    map[string]bool{"docker": true, "trivy": true},
			daemonDown: true,
		},
	})
	report := engine.Scan(context.Background(), nil)

	for _, d := range report.Domains {
		// The CVE domain still tries the host's own packages, so it reports an
		// error where the others report a skip.
		if d.State == model.ScanDone || (d.Source != model.SourceCVE && d.State != model.ScanSkipped) {
			t.Errorf("%s domain state = %v, want skipped (or, for cve, not done)", d.Source, d.State)
		}
		if !strings.Contains(d.Reason, "sudo") {
			t.Errorf("%s reason should tell the user how to fix it, got %q", d.Source, d.Reason)
		}
	}
	for _, ax := range report.Score.Axes {
		if (ax.Source == model.SourceCompose || ax.Source == model.SourceCVE) && ax.Applicable {
			t.Errorf("%s axis must be N/A when the daemon is unreachable", ax.Source)
		}
	}
}

// The registry decides whether a fix exists. The checker can ask for more human
// judgment than the fix's shape does: ssh.passwordauth as Auto would disable
// password logins unattended on a host reached only by password.
func TestClassifyTakesTheMoreCautiousKind(t *testing.T) {
	e := New(Config{Fixes: fix.Default()})

	cases := []struct {
		name    string
		finding model.Finding
		want    model.RemediationKind
		why     string
	}{
		{
			name: "checker Review beats registered Auto",
			finding: model.NewFinding("ssh.passwordauth", "password auth", model.SeverityMedium,
				model.SourceSSH, model.RemediationReview,
				model.WithEvidence("config", "/etc/ssh/sshd_config")),
			want: model.RemediationReview,
			why:  "a lockout risk must not be batch-applied",
		},
		{
			name: "checker Auto and registered Auto stays Auto",
			finding: model.NewFinding("compose.ds018", "exposed datastore", model.SeverityHigh,
				model.SourceCompose, model.RemediationAuto,
				model.WithService("cache"),
				model.WithMetadata("file", "/tmp/docker-compose.yml"),
				model.WithEvidence("port", "6379")),
			want: model.RemediationAuto,
			why:  "a reversible, unambiguous compose edit is safe unattended",
		},
		{
			name: "fixable with no fix that builds is demoted to Manual",
			finding: model.NewFinding("compose.ds016", "docker socket", model.SeverityHigh,
				model.SourceCompose, model.RemediationReview,
				model.WithService("app"),
				model.WithMetadata("file", "/tmp/docker-compose.yml")),
			want: model.RemediationManual,
			why:  "the finding names no mount to remove, so there is no fix button",
		},
		{
			name: "CVE image rollup keeps its fix",
			finding: model.NewFinding("cve.outdated-image", "outdated image", model.SeverityHigh,
				model.SourceCVE, model.RemediationReview,
				model.WithService("stack/cache"),
				model.WithMetadata("file", "/tmp/docker-compose.yml"),
				model.WithMetadata("service", "cache"),
				model.WithEvidence("reference", "tag")),
			want: model.RemediationReview,
			why:  "re-pulling a mutable tag is a real remediation the user should see first",
		},
		{
			name: "digest-pinned rollup is demoted to Manual",
			finding: model.NewFinding("cve.outdated-image", "outdated image", model.SeverityHigh,
				model.SourceCVE, model.RemediationManual,
				model.WithService("stack/cache"),
				model.WithMetadata("file", "/tmp/docker-compose.yml"),
				model.WithMetadata("service", "cache"),
				model.WithEvidence("reference", "digest")),
			want: model.RemediationManual,
			why:  "pulling a digest is a no-op, and the builder refuses to build one",
		},
		{
			name: "an individual CVE never resolves to the rollup's fix",
			finding: model.NewFinding("cve.cve-2021-1234", "openssl overflow", model.SeverityHigh,
				model.SourceCVE, model.RemediationReview,
				model.WithService("stack/cache"),
				model.WithMetadata("file", "/tmp/docker-compose.yml"),
				model.WithMetadata("service", "cache")),
			want: model.RemediationManual,
			why:  "the checker no longer emits these, and no builder may ever match one",
		},
		{
			name: "a firewall fix without the SSH ports is demoted to Manual",
			finding: model.NewFinding("firewall.inactive", "no firewall", model.SeverityHigh,
				model.SourceFirewall, model.RemediationReview),
			want: model.RemediationManual,
			why:  "enabling a firewall without knowing the SSH port could cut off access",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := []model.Finding{tc.finding}
			e.classify(findings)
			if got := findings[0].Remediation; got != tc.want {
				t.Errorf("%s: remediation = %v, want %v (%s)", tc.finding.ID, got, tc.want, tc.why)
			}
		})
	}
}

// tallyRunner counts how many times each command reached the host.
type tallyRunner struct {
	mu       sync.Mutex
	calls    map[string]int
	composeF string
}

func (r *tallyRunner) LookPath(string) (string, error) { return "/usr/bin/x", nil }

func (r *tallyRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	joined := name + " " + strings.Join(args, " ")
	r.mu.Lock()
	r.calls[joined]++
	r.mu.Unlock()

	switch {
	case joined == "docker version --format {{.Server.Version}}":
		return []byte("27.0.3\n"), nil
	case joined == "docker compose ls --all --format json":
		return []byte(`[{"Name":"demo","ConfigFiles":"` + r.composeF + `"}]`), nil
	case joined == "docker ps --quiet --no-trunc":
		return []byte(""), nil
	case name == "trivy":
		return []byte(`{"Results":[]}`), nil
	}
	return nil, errors.New("unexpected command: " + joined)
}

func (r *tallyRunner) count(cmd string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[cmd]
}

// The compose and CVE checkers both enumerate compose projects and containers.
// The scan cache answers the second one without running docker again.
func TestScanAsksTheHostEachQuestionOnce(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	yml := "services:\n  cache:\n    image: redis\n    ports:\n      - \"6379:6379\"\n"
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}

	r := &tallyRunner{calls: map[string]int{}, composeF: path}
	engine := New(Config{
		Registry: check.NewRegistry(composecheck.New(), cvecheck.New()),
		Store:    history.NewStore(t.TempDir()),
		Runner:   r,
	})
	engine.Scan(context.Background(), nil)

	for _, cmd := range []string{
		"docker compose ls --all --format json",
		"docker ps --quiet --no-trunc",
		"docker version --format {{.Server.Version}}",
	} {
		if n := r.count(cmd); n != 1 {
			t.Errorf("%q ran %d times in one scan, want 1", cmd, n)
		}
	}
}

// A fix's commands change the host. From a cache, the second `ufw allow` of a
// session would never run.
func TestFixCommandsBypassTheScanCache(t *testing.T) {
	r := &tallyRunner{calls: map[string]int{}}
	engine := New(Config{Store: history.NewStore(t.TempDir()), Runner: r})

	for range 3 {
		if _, err := engine.runner.Run(context.Background(), "trivy"); err != nil {
			t.Fatal(err)
		}
	}
	if n := r.count("trivy "); n != 3 {
		t.Errorf("the engine's fix runner ran %d commands, want 3; it is caching", n)
	}
}

// cancelEngine builds an engine over a real compose file, so that a scan which
// finishes has findings.
func cancelEngine(t *testing.T) *Engine {
	t.Helper()
	path := filepath.Join(t.TempDir(), "docker-compose.yml")
	body := "services:\n  cache:\n    image: redis\n    ports:\n      - \"6379:6379\"\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return New(Config{
		Registry: check.NewRegistry(composecheck.New()),
		Fixes:    fix.Default(),
		Store:    history.NewStore(t.TempDir()),
		Runner: fakeRunner{
			present: map[string]bool{"docker": true},
			lsJSON:  `[{"Name":"demo","ConfigFiles":"` + path + `"}]`,
		},
	})
}

// A cancelled scan's commands were killed, so its empty result must not replace a
// good report.
func TestCancelledScanDoesNotReplaceTheCurrentReport(t *testing.T) {
	e := cancelEngine(t)
	good := e.Scan(context.Background(), nil)
	if len(good.Findings) == 0 {
		t.Fatal("fixture produced no findings; the test would prove nothing")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.Scan(ctx, nil)

	cur, ok := e.Current()
	if !ok {
		t.Fatal("a cancelled scan cleared hasRun")
	}
	if len(cur.Findings) != len(good.Findings) {
		t.Errorf("current report now has %d findings, want the %d from the good scan",
			len(cur.Findings), len(good.Findings))
	}
}

// A persisted cancelled scan would be the baseline of the next delta.
func TestCancelledScanIsNotPersisted(t *testing.T) {
	e := cancelEngine(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.Scan(ctx, nil)

	if _, ok, _ := e.store.LastReport(); ok {
		t.Error("a cancelled scan was written to the store")
	}
}
