package cve

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/check/checktest"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

func TestCVESkipsWithoutTrivy(t *testing.T) {
	ok, reason := New().Available(context.Background(), platform.Env{Runner: checktest.New().Only("docker").Docker("27.0.3")})
	if ok {
		t.Error("should skip without Trivy")
	}
	if reason == "" {
		t.Error("skip should have a reason")
	}
}

func TestCVEAvailableWithTrivyAlone(t *testing.T) {
	ok, _ := New().Available(context.Background(), platform.Env{Runner: checktest.New().Only("trivy")})
	if !ok {
		t.Error("should be available with trivy present: the host's own packages are there to scan")
	}
}

// A docker CLI on PATH does not mean the daemon answers. Reporting no
// vulnerabilities here would score an unscanned host as perfect.
func TestCVEUnreachableDaemonIsAGapNotAClean(t *testing.T) {
	r := &scriptRunner{dockerDown: true}
	_, err := New().Check(context.Background(), platform.Env{Runner: r})
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("an unreachable daemon must degrade the axis, got %v", err)
	}
	if !strings.Contains(err.Error(), "sudo") {
		t.Errorf("the gap should tell the user how to fix it, got %q", err)
	}
}

func TestCVEWithoutDockerScansTheHostOnly(t *testing.T) {
	r := &scriptRunner{noDocker: true, host: hostUnpatched}
	fs, err := New().Check(context.Background(), platform.Env{Runner: r})
	if err != nil {
		t.Fatalf("a host without docker is fully covered by the host scan: %v", err)
	}
	if len(fs) != 1 || fs[0].ID != "cve.unpatched-host" {
		t.Fatalf("want one cve.unpatched-host, got %v", fs)
	}
}

// hostUnpatched has two reportable entries and two that must not be reported: one
// the distribution has fixed and one it declined to fix.
const hostUnpatched = `{"Results":[{"Vulnerabilities":[
{"VulnerabilityID":"CVE-2026-27585","PkgName":"caddy","InstalledVersion":"2.6.2-6ubuntu0.24.04.3","Status":"affected","Severity":"HIGH"},
{"VulnerabilityID":"CVE-2026-27589","PkgName":"caddy","InstalledVersion":"2.6.2-6ubuntu0.24.04.3","Status":"affected","Severity":"MEDIUM"},
{"VulnerabilityID":"CVE-2026-1000","PkgName":"openssl","InstalledVersion":"3.0.13","FixedVersion":"3.0.13-0ubuntu3.5","Status":"fixed","Severity":"HIGH"},
{"VulnerabilityID":"CVE-2026-2000","PkgName":"linux-image-6.8.0-41-generic","InstalledVersion":"6.8.0-41","Status":"will_not_fix","Severity":"HIGH"}]}]}`

func TestTheHostScanReportsOnlyWhatTheDistributionHasNotFixed(t *testing.T) {
	fs, err := parseHostTrivy([]byte(hostUnpatched))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("want one rollup, got %d", len(fs))
	}
	f := fs[0]
	if f.ID != "cve.unpatched-host" || f.Remediation != model.RemediationUnavailable || f.Severity != model.SeverityHigh {
		t.Errorf("got %s %v %v", f.ID, f.Remediation, f.Severity)
	}
	if f.Evidence["count"] != "2" || f.Evidence["packages"] != "caddy" {
		t.Errorf("want caddy's two CVEs only, got count=%s packages=%s", f.Evidence["count"], f.Evidence["packages"])
	}
	if strings.Contains(f.Evidence["cves"], "CVE-2026-1000") || strings.Contains(f.Evidence["cves"], "CVE-2026-2000") {
		t.Errorf("a fixed or will-not-fix entry leaked in: %s", f.Evidence["cves"])
	}
}

func TestACleanHostScanProducesNoFinding(t *testing.T) {
	fs, err := parseHostTrivy([]byte(`{"Results":[]}`))
	if err != nil || len(fs) != 0 {
		t.Errorf("got %v, %v", fs, err)
	}
}

// scriptRunner scripts a full Check().
type scriptRunner struct {
	lsJSON string
	// psIDs is the output of `docker ps --quiet --no-trunc`.
	psIDs       string
	inspectJSON string
	psErr       bool
	trivy       map[string]string // JSON output by image
	trivyErr    map[string]bool   // images whose scan fails
	// warmErr fails the vulnerability-DB download.
	warmErr bool
	// host is the host package scan's output ("" is a clean host).
	host    string
	hostErr bool
	// noDocker removes docker from PATH; dockerDown makes the daemon not
	// answer.
	noDocker, dockerDown bool
	// dbJSON is `trivy version --format json` and imageIDs answers `docker
	// image inspect`. Empty values leave the cache off.
	dbJSON   string
	imageIDs map[string]string

	// The checker scans images concurrently, so the recorded fields below need
	// a lock.
	mu   sync.Mutex
	argv []string // the last trivy argv, for flag assertions
	// calls records the trivy image invocations in order: "warm" for the DB
	// download, the image name for a scan.
	calls     []string
	hostCalls int
}

func (s *scriptRunner) lastArgv() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.argv)
}

func (s *scriptRunner) trivyCalls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

func (s *scriptRunner) LookPath(name string) (string, error) {
	if name == "docker" && s.noDocker {
		return "", errors.New("not found")
	}
	return "/usr/bin/" + name, nil
}

func (s *scriptRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	joined := strings.Join(args, " ")
	switch {
	case checktest.IsDockerProbe(name, args):
		if s.noDocker || s.dockerDown {
			return nil, errors.New("permission denied while trying to connect to the Docker daemon socket")
		}
		return []byte("27.0.3\n"), nil
	case name == "trivy" && len(args) > 0 && args[0] == "rootfs":
		s.mu.Lock()
		s.hostCalls++
		s.mu.Unlock()
		if s.hostErr {
			return nil, errors.New("failed to analyze the root filesystem")
		}
		if s.host == "" {
			return []byte(`{"Results":[]}`), nil
		}
		return []byte(s.host), nil
	case name == "docker" && joined == "compose ls --all --format json":
		return []byte(s.lsJSON), nil
	case name == "docker" && joined == "ps --quiet --no-trunc":
		if s.psErr {
			return nil, errors.New("cannot connect to the Docker daemon")
		}
		return []byte(s.psIDs), nil
	case name == "docker" && args[0] == "inspect":
		return []byte(s.inspectJSON), nil
	case name == "trivy" && len(args) > 0 && args[0] == "version":
		if s.dbJSON == "" {
			return nil, errors.New("no vulnerability DB")
		}
		return []byte(s.dbJSON), nil
	case name == "docker" && len(args) > 1 && args[0] == "image" && args[1] == "inspect":
		id, ok := s.imageIDs[args[len(args)-1]]
		if !ok {
			return nil, errors.New("No such image")
		}
		return []byte(id + "\n"), nil
	case name == "trivy" && slices.Contains(args, "--download-db-only"):
		s.mu.Lock()
		s.calls = append(s.calls, "warm")
		s.mu.Unlock()
		if s.warmErr {
			return nil, errors.New("failed to download vulnerability DB")
		}
		return nil, nil
	case name == "trivy":
		image := args[len(args)-1]
		s.mu.Lock()
		s.argv = args
		s.calls = append(s.calls, image)
		s.mu.Unlock()
		if s.trivyErr[image] {
			return nil, errors.New("failed to download vulnerability DB")
		}
		return []byte(s.trivy[image]), nil
	}
	return nil, errors.New("unexpected command: " + name + " " + joined)
}

// composeProject returns a runner for a two-service compose project.
func composeProject(t *testing.T) *scriptRunner {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	yml := "services:\n  cache:\n    image: redis:7\n  db:\n    image: postgres:13\n"
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	return &scriptRunner{
		lsJSON:   `[{"Name":"stack","ConfigFiles":"` + path + `"}]`,
		trivy:    map[string]string{},
		trivyErr: map[string]bool{},
	}
}

const oneVuln = `{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2021-1234","PkgName":"openssl","InstalledVersion":"1.0","FixedVersion":"1.1","Severity":"HIGH","Title":"overflow"}]}]}`

// Without the DB downloaded first and a private analysis cache for each process,
// parallel scans fail and the axis scores higher the fewer images were seen.
func TestConcurrentScansDoNotShareOneTrivyCache(t *testing.T) {
	r := composeProject(t)
	r.trivy["redis:7"] = oneVuln
	r.trivy["postgres:13"] = oneVuln

	if _, err := New().Check(context.Background(), platform.Env{Runner: r}); err != nil {
		t.Fatalf("Check: %v", err)
	}

	calls := r.trivyCalls()
	if len(calls) == 0 || calls[0] != "warm" {
		t.Fatalf("trivy was called as %v; the DB download has to come first, or "+
			"the image scans race to fetch it and every one of them fails", calls)
	}
	if slices.Contains(calls[1:], "warm") {
		t.Errorf("the DB was downloaded more than once: %v", calls)
	}
	if argv := r.lastArgv(); !slices.Contains(argv, "--cache-backend") {
		t.Errorf("image scans ran as %v, with no private analysis cache; four of "+
			"those at once contend for one BoltDB lock and the losers exit", argv)
	}
}

// The warm-up also fails on a host with no network and a pre-seeded DB, where
// scanning one image at a time still works.
func TestAFailedWarmUpScansSeriallyRatherThanNotAtAll(t *testing.T) {
	r := composeProject(t)
	r.warmErr = true
	r.trivy["redis:7"] = oneVuln
	r.trivy["postgres:13"] = oneVuln

	findings, err := New().Check(context.Background(), platform.Env{Runner: r})
	if err != nil {
		t.Fatalf("a failed warm-up stopped the scan: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("no findings; the images were never scanned after the warm-up failed")
	}
	if argv := r.lastArgv(); slices.Contains(argv, "--cache-backend") {
		t.Errorf("image scans ran as %v; the flag the warm-up just failed on must "+
			"not be handed to the scans, or a Trivy that rejects it fails them all", argv)
	}
}

func TestCVEPartialScanIsDegraded(t *testing.T) {
	r := composeProject(t)
	r.trivy["redis:7"] = oneVuln
	r.trivyErr["postgres:13"] = true

	findings, err := New().Check(context.Background(), platform.Env{Runner: r})

	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("expected a PartialError, got %v", err)
	}
	if partial.Covered != 2 || partial.Total != 3 {
		t.Errorf("coverage = %d/%d, want 2/3", partial.Covered, partial.Total)
	}
	if len(findings) != 1 {
		t.Errorf("partial scan should keep the findings it did get, got %d", len(findings))
	}
}

func TestCVEUnparsedProjectCountsAlongsideAFailedImage(t *testing.T) {
	r := composeProject(t)
	r.lsJSON = withBrokenProject(r.lsJSON)
	r.trivy["redis:7"] = oneVuln
	r.trivyErr["postgres:13"] = true

	_, err := New().Check(context.Background(), platform.Env{Runner: r})

	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("expected a PartialError, got %v", err)
	}
	if !strings.Contains(partial.Reason, "/nonexistent/docker-compose.yml") {
		t.Errorf("the unparsed compose file is missing from %q", partial.Reason)
	}
	// Covered: the host and one image.
	if partial.Covered != 2 || partial.Total != 4 {
		t.Errorf("coverage = %d/%d, want 2/4", partial.Covered, partial.Total)
	}
}

func TestCVEUnparsedProjectAndFailedEnumerationBothReported(t *testing.T) {
	r := composeProject(t)
	r.lsJSON = withBrokenProject(r.lsJSON)
	r.psErr = true
	r.trivy["redis:7"] = `{"Results":[]}`
	r.trivy["postgres:13"] = `{"Results":[]}`

	_, err := New().Check(context.Background(), platform.Env{Runner: r})

	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("expected a PartialError, got %v", err)
	}
	if !strings.Contains(partial.Reason, "/nonexistent/docker-compose.yml") {
		t.Errorf("the unparsed compose file is missing from %q", partial.Reason)
	}
	if !strings.Contains(partial.Reason, "outside Compose") {
		t.Errorf("the failed container enumeration is missing from %q", partial.Reason)
	}
}

// withBrokenProject adds a project whose config file cannot be parsed.
func withBrokenProject(lsJSON string) string {
	return strings.TrimSuffix(lsJSON, "]") +
		`,{"Name":"broken","ConfigFiles":"/nonexistent/docker-compose.yml"}]`
}

// A Degraded domain is still scored, so a scan that covered nothing must be an
// ordinary error.
func TestCVEAllImagesFailingIsError(t *testing.T) {
	r := composeProject(t)
	r.hostErr = true
	r.trivyErr["redis:7"] = true
	r.trivyErr["postgres:13"] = true

	findings, err := New().Check(context.Background(), platform.Env{Runner: r})
	if err == nil {
		t.Fatal("expected an error when no image could be scanned")
	}
	var partial *check.PartialError
	if errors.As(err, &partial) {
		t.Error("a total failure must not be reported as partial coverage")
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings, got %d", len(findings))
	}
}

func TestCVECleanScanIsNotDegraded(t *testing.T) {
	r := composeProject(t)
	r.trivy["redis:7"] = `{"Results":[]}`
	r.trivy["postgres:13"] = `{"Results":[]}`

	if _, err := New().Check(context.Background(), platform.Env{Runner: r}); err != nil {
		t.Errorf("a fully successful scan should not error: %v", err)
	}
}

func TestCVENoImagesIsClean(t *testing.T) {
	r := composeProject(t)
	r.lsJSON = `[]`

	findings, err := New().Check(context.Background(), platform.Env{Runner: r})
	if err != nil {
		t.Errorf("no images should not be an error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings, got %d", len(findings))
	}
}

func TestCVEPassesTimeoutToTrivy(t *testing.T) {
	r := composeProject(t)
	r.trivy["redis:7"] = `{"Results":[]}`
	r.trivy["postgres:13"] = `{"Results":[]}`

	if _, err := New().Check(context.Background(), platform.Env{Runner: r}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(r.lastArgv(), "--timeout") {
		t.Errorf("trivy invoked without --timeout: %v", r.lastArgv())
	}
}

func TestParseTrivyFixedAndUnfixed(t *testing.T) {
	out := `{
      "Results": [
        {"Vulnerabilities": [
          {"VulnerabilityID":"CVE-2021-1234","PkgName":"openssl","InstalledVersion":"1.0","FixedVersion":"1.1","Severity":"HIGH","Title":"buffer overflow","PrimaryURL":"http://x"},
          {"VulnerabilityID":"CVE-2022-9999","PkgName":"zlib","InstalledVersion":"1.2","FixedVersion":"","Severity":"CRITICAL","Title":"rce"}
        ]}
      ]
    }`
	fs, err := parseTrivy([]byte(out), target{image: "myimage:1", service: "web", file: "/tmp/docker-compose.yml", project: "stack"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(fs))
	}
	byID := map[string]model.Finding{}
	for _, f := range fs {
		if f.Validate() != nil {
			t.Errorf("invalid finding %s", f.ID)
		}
		byID[f.ID] = f
	}

	fixed := byID["cve.outdated-image"]
	if fixed.Remediation != model.RemediationReview {
		t.Errorf("fixable group should be Review, got %v", fixed.Remediation)
	}
	if fixed.Severity != model.SeverityHigh {
		t.Errorf("severity = %v, want high", fixed.Severity)
	}

	unfixed := byID["cve.unpatched-image"]
	if unfixed.Remediation != model.RemediationUnavailable {
		t.Errorf("unpatched group should be Unavailable, got %v", unfixed.Remediation)
	}
	if unfixed.Severity != model.SeverityHigh {
		t.Errorf("severity = %v, want high", unfixed.Severity)
	}
}

func TestNoPerCVEFindings(t *testing.T) {
	out := `{"Results":[{"Vulnerabilities":[
      {"VulnerabilityID":"CVE-2021-1234","PkgName":"openssl","FixedVersion":"1.1","Severity":"HIGH"},
      {"VulnerabilityID":"CVE-2022-9999","PkgName":"zlib","FixedVersion":"","Severity":"CRITICAL"}
    ]}]}`
	fs, err := parseTrivy([]byte(out), target{image: "myimage:1", service: "web", file: "f", project: "p"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if strings.HasPrefix(f.ID, "cve.cve-") {
			t.Errorf("finding %s is named after one vulnerability", f.ID)
		}
	}
}

func TestAllUnfixableStillReportsTheImage(t *testing.T) {
	out := `{"Results":[{"Vulnerabilities":[
      {"VulnerabilityID":"CVE-1","PkgName":"a","FixedVersion":"","Severity":"CRITICAL"},
      {"VulnerabilityID":"CVE-2","PkgName":"b","FixedVersion":"","Severity":"HIGH"}
    ]}]}`
	fs, err := parseTrivy([]byte(out), target{image: "redis:7", service: "cache", file: "f", project: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("expected exactly the unpatched finding, got %d", len(fs))
	}
	if fs[0].ID != "cve.unpatched-image" {
		t.Fatalf("got %s, want cve.unpatched-image", fs[0].ID)
	}
	// `hostveil scan` exits non-zero on this severity.
	if fs[0].Severity != model.SeverityHigh {
		t.Errorf("severity = %v, want high", fs[0].Severity)
	}
}

func TestCleanImageProducesNoFindings(t *testing.T) {
	fs, err := parseTrivy([]byte(`{"Results":[]}`), target{image: "redis:7", service: "cache", file: "f", project: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("expected no findings for a clean image, got %d", len(fs))
	}
}

// The list is built from a map, and an unstable order would read as a change.
func TestWorstListIsDeterministic(t *testing.T) {
	var vulns []string
	for i := range 12 {
		vulns = append(vulns, fmt.Sprintf(`{"VulnerabilityID":"CVE-2024-%04d","PkgName":"p","FixedVersion":"2","Severity":"HIGH"}`, i))
	}
	out := `{"Results":[{"Vulnerabilities":[` + strings.Join(vulns, ",") + `]}]}`

	first, err := parseTrivy([]byte(out), target{image: "img", service: "svc", file: "f", project: "p"})
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		again, err := parseTrivy([]byte(out), target{image: "img", service: "svc", file: "f", project: "p"})
		if err != nil {
			t.Fatal(err)
		}
		if again[0].Description != first[0].Description {
			t.Fatalf("description is not stable across parses:\n %q\n %q", first[0].Description, again[0].Description)
		}
	}
	if !strings.Contains(first[0].Description, "and 7 more") {
		t.Errorf("description should say how many were not named, got %q", first[0].Description)
	}
	if got := first[0].Evidence["count"]; got != "12" {
		t.Errorf("count = %q, want 12", got)
	}
	if n := strings.Count(first[0].Evidence["cves"], "CVE-"); n != 12 {
		t.Errorf("evidence should carry all 12 CVE IDs, got %d", n)
	}
	// clirender wraps on whitespace.
	if strings.Contains(first[0].Evidence["cves"], ",CVE") {
		t.Error("CVE list must be separated by comma+space")
	}
}

func TestImageFindingsAreUniquePerProject(t *testing.T) {
	out := `{"Results":[{"Vulnerabilities":[
      {"VulnerabilityID":"CVE-1","PkgName":"a","FixedVersion":"2","Severity":"HIGH"}
    ]}]}`
	a, err := parseTrivy([]byte(out), target{image: "postgres:13", service: "db", file: "/cloud/compose.yml", project: "cloud"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := parseTrivy([]byte(out), target{image: "mysql:8", service: "db", file: "/mgmt/compose.yml", project: "mgmt"})
	if err != nil {
		t.Fatal(err)
	}
	if a[0].Key() == b[0].Key() {
		t.Errorf("two images collided on key %q", a[0].Key())
	}
	if a[0].Metadata["service"] != "db" {
		t.Errorf("metadata service = %q, want the unqualified db", a[0].Metadata["service"])
	}
}

func rollupOf(t *testing.T, fs []model.Finding) model.Finding {
	t.Helper()
	var found []model.Finding
	for _, f := range fs {
		if f.ID == "cve.outdated-image" {
			found = append(found, f)
		}
	}
	if len(found) != 1 {
		t.Fatalf("expected exactly 1 rollup, got %d", len(found))
	}
	return found[0]
}

func TestRollupSeverityIgnoresUnfixableCVEs(t *testing.T) {
	out := `{"Results":[{"Vulnerabilities":[
      {"VulnerabilityID":"CVE-1","PkgName":"a","FixedVersion":"2","Severity":"MEDIUM"},
      {"VulnerabilityID":"CVE-2","PkgName":"b","FixedVersion":"","Severity":"CRITICAL"}
    ]}]}`
	fs, err := parseTrivy([]byte(out), target{image: "redis:7", service: "cache", file: "/stack/docker-compose.yml", project: "stack"})
	if err != nil {
		t.Fatal(err)
	}
	r := rollupOf(t, fs)
	if r.Severity != model.SeverityMedium {
		t.Errorf("severity = %v, want medium (the worst fixable); the unfixable critical must not count", r.Severity)
	}
	if r.Evidence["count"] != "1" {
		t.Errorf("count = %q, want 1", r.Evidence["count"])
	}
	if r.Evidence["worst_cve"] != "CVE-1" {
		t.Errorf("worst_cve = %q, want CVE-1", r.Evidence["worst_cve"])
	}
	if r.Remediation != model.RemediationReview {
		t.Errorf("remediation = %v, want Review", r.Remediation)
	}
}

func TestNoRollupWhenNothingIsFixable(t *testing.T) {
	out := `{"Results":[{"Vulnerabilities":[
      {"VulnerabilityID":"CVE-1","PkgName":"a","FixedVersion":"","Severity":"CRITICAL"}
    ]}]}`
	fs, err := parseTrivy([]byte(out), target{image: "redis:7", service: "cache", file: "f", project: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("expected only the per-CVE finding, got %d", len(fs))
	}
	if fs[0].ID == "cve.outdated-image" {
		t.Error("a rollup was emitted with no fixable CVE to act on")
	}
}

func TestRollupForDigestPinnedImageIsManual(t *testing.T) {
	out := `{"Results":[{"Vulnerabilities":[
      {"VulnerabilityID":"CVE-1","PkgName":"a","FixedVersion":"2","Severity":"HIGH"}
    ]}]}`
	fs, err := parseTrivy([]byte(out), target{image: "redis@sha256:abc123", service: "cache", file: "f", project: "p"})
	if err != nil {
		t.Fatal(err)
	}
	r := rollupOf(t, fs)
	if r.Remediation != model.RemediationManual {
		t.Errorf("remediation = %v, want Manual for a digest pin", r.Remediation)
	}
	if r.Evidence["reference"] != "digest" {
		t.Errorf("reference = %q, want digest", r.Evidence["reference"])
	}
}

func TestRollupCarriesComposeFilePath(t *testing.T) {
	r := composeProject(t)
	r.trivy["redis:7"] = oneVuln
	r.trivy["postgres:13"] = `{"Results":[]}`

	findings, err := New().Check(context.Background(), platform.Env{Runner: r})
	if err != nil {
		t.Fatal(err)
	}
	roll := rollupOf(t, findings)
	if roll.Metadata["file"] == "" || !strings.HasSuffix(roll.Metadata["file"], "docker-compose.yml") {
		t.Errorf("rollup metadata file = %q, want the discovered compose path", roll.Metadata["file"])
	}
	if roll.Metadata["project"] != "stack" {
		t.Errorf("rollup metadata project = %q, want stack", roll.Metadata["project"])
	}
	if roll.Service != "stack/cache" {
		t.Errorf("rollup service = %q, want stack/cache", roll.Service)
	}
	if roll.Metadata["service"] != "cache" {
		t.Errorf("metadata service = %q, want the unqualified cache", roll.Metadata["service"])
	}
}

func TestOneRollupPerImage(t *testing.T) {
	r := composeProject(t)
	r.trivy["redis:7"] = oneVuln
	r.trivy["postgres:13"] = oneVuln

	findings, err := New().Check(context.Background(), platform.Env{Runner: r})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range findings {
		if f.ID == "cve.outdated-image" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("got %d rollups for 2 images, want 2", n)
	}
}

func TestParseTrivyGarbageErrors(t *testing.T) {
	if _, err := parseTrivy([]byte("not json"), target{image: "img", service: "svc", file: "f", project: "p"}); err == nil {
		t.Error("expected error on non-JSON trivy output")
	}
}

func FuzzParseTrivy(f *testing.F) {
	f.Add([]byte(`{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-1"}]}]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`garbage`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseTrivy(data, target{image: "img", service: "svc", file: "f", project: "p"})
	})
}

func TestSummaryNamesEachSeverityOnce(t *testing.T) {
	out := `{"Results":[{"Vulnerabilities":[
		{"VulnerabilityID":"CVE-1","PkgName":"p","FixedVersion":"2","Severity":"CRITICAL"},
		{"VulnerabilityID":"CVE-2","PkgName":"p","FixedVersion":"2","Severity":"HIGH"},
		{"VulnerabilityID":"CVE-3","PkgName":"p","FixedVersion":"2","Severity":"MEDIUM"}]}]}`

	findings, err := parseTrivy([]byte(out), target{image: "img", service: "svc", file: "f", project: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("want one rolled-up finding, got %d", len(findings))
	}

	desc := findings[0].Description
	for _, sev := range model.AllSeverities() {
		name := strings.ToLower(sev.String())
		if n := strings.Count(desc, " "+name); n > 1 {
			t.Errorf("%q appears %d times in the description, which counts the same "+
				"vulnerabilities twice:\n%s", name, n, desc)
		}
	}

	// CRITICAL and HIGH both map to the top level.
	top := strings.ToLower(model.AllSeverities()[0].String())
	if got := findings[0].Evidence[top]; got != "2" {
		t.Errorf("evidence[%q] = %q, want 2", top, got)
	}
}

func TestComposeDiscoverErrorKeepsHostCVEsAndMetadataFiles(t *testing.T) {
	hostOut := `{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2025-1","PkgName":"curl","FixedVersion":"","Severity":"HIGH"}]}]}`
	r := &scriptRunner{
		host:   hostOut,
		lsJSON: "not-valid-json",
	}
	fs, err := New().Check(context.Background(), platform.Env{Runner: r})
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("expected PartialError on compose.Discover failure, got %v", err)
	}
	if len(fs) != 1 || fs[0].ID != "cve.unpatched-host" {
		t.Errorf("host CVEs must be preserved on compose.Discover error; got %v", fs)
	}

	out := `{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2025-2","PkgName":"openssl","FixedVersion":"2.0","Severity":"HIGH"}]}]}`
	imgFs, err := parseTrivy([]byte(out), target{
		image:   "nginx:1.25",
		service: "web",
		file:    "/opt/app/docker-compose.yml",
		files:   []string{"/opt/app/docker-compose.yml", "/opt/app/override.yml"},
		project: "app",
	})
	if err != nil || len(imgFs) != 1 {
		t.Fatalf("parseTrivy: fs=%v err=%v", imgFs, err)
	}
	wantFiles := "/opt/app/docker-compose.yml" + model.PathListSeparator + "/opt/app/override.yml"
	if imgFs[0].Metadata["files"] != wantFiles {
		t.Errorf("Metadata[files] = %q, want %q", imgFs[0].Metadata["files"], wantFiles)
	}
}
