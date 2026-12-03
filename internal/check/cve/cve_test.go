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

// The bug this guards: the docker CLI on PATH says nothing about whether this
// user may talk to the socket. Treating presence as reachability let the scan
// proceed, fail on every image, and report zero vulnerabilities, which scores
// as a perfect 100 on a host that was never scanned. The host's
// packages are still scanned, so the axis is Degraded and says why.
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

// No docker at all means no images, which is a complete answer: only the
// host's packages are scanned, and nothing is missing.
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

// hostUnpatched is Caddy 2.6.2 on Ubuntu noble, the case #862 reported, plus
// the two kinds of entry the host scan must not report: one the distribution
// has fixed (the updates domain charges it) and one it has decided not to.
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

// scriptRunner scripts a full Check(): a compose project on disk plus a
// per-image Trivy result (or failure).
type scriptRunner struct {
	lsJSON string
	// psIDs is the output of `docker ps --quiet --no-trunc`; empty means no
	// containers exist outside the compose projects lsJSON describes.
	psIDs string
	// inspectJSON is the output of `docker inspect <ids...>`.
	inspectJSON string
	// psErr makes container enumeration fail, which is a partial result.
	psErr    bool
	trivy    map[string]string // image → JSON output
	trivyErr map[string]bool   // image → fail
	// warmErr fails the vulnerability-DB download, which is what an
	// air-gapped host with a hand-seeded DB looks like.
	warmErr bool
	// host is the host package scan's output ("" means a clean host), and
	// hostErr makes it fail.
	host    string
	hostErr bool
	// noDocker removes docker from PATH; dockerDown leaves it on PATH with
	// no daemon to answer.
	noDocker, dockerDown bool
	// dbJSON is `trivy version --format json`; imageIDs answers
	// `docker image inspect`. Both are empty outside the cache tests, which
	// leaves the cache off.
	dbJSON   string
	imageIDs map[string]string

	// The checker scans images concurrently, so this fake is called from
	// several goroutines at once. Only the recording needs guarding: the
	// scripted maps are written before the scan starts and only read during
	// it. The real DefaultRunner is stateless and needs none of this.
	mu   sync.Mutex
	argv []string // the last trivy argv, for flag assertions
	// calls records every trivy invocation in order: "warm" for the DB
	// download, the image name for a scan. The order matters: the
	// download has to finish before the first scan starts.
	calls []string
	// hostCalls counts host package scans.
	hostCalls int
}

// lastArgv returns the most recent trivy invocation's arguments.
func (s *scriptRunner) lastArgv() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.argv)
}

// trivyCalls returns what trivy was asked to do, in order.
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

// composeProject writes a two-service compose file and returns the runner
// wired to discover it.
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

// Some images unscannable is Degraded: the findings we did get are real and
// worth keeping, but the picture is incomplete and must say so.
// Concurrent Trivy processes cannot share one cache directory, and this
// checker starts four. Both halves of the fix are pinned here because either
// one alone leaves the scan failing: without the DB downloaded first, all four
// race to fetch it and all four die; without a private analysis cache, they
// race for its lock and most die. On the demo VM that showed up as 1 of 7
// images covered and a vulnerability axis of 44/100 where the truth was 16:
// wrong in the flattering direction, because an image that could not be
// scanned contributes no vulnerabilities.
//
// Order is asserted along with presence. A DB download that happens somewhere
// in the middle of the fan-out prevents nothing.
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

// The fast path is not available on every Trivy: `--cache-backend` is
// experimental and `memory` is newer than the flag. An unsupported value fails
// the warm-up exactly like a host with no network does, and nothing here can
// tell those apart, so both fall back to scanning one image at a time, which
// no version of Trivy has ever had trouble with.
//
// Treating the warm-up as a dependency instead would turn a working offline
// scan into no scan at all: a bigger hole than the one being closed.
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
	// The host's packages and one image scanned; one image failed.
	if partial.Covered != 2 || partial.Total != 3 {
		t.Errorf("coverage = %d/%d, want 2/3", partial.Covered, partial.Total)
	}
	// The one image that did scan contributes its finding; nothing may be
	// invented for the image that failed.
	if len(findings) != 1 {
		t.Errorf("partial scan should keep the findings it did get, got %d", len(findings))
	}
}

// An unparsed compose file is a set of images the scan never even knew to
// look at, and the clean branch already counts it, but the branch that
// handles a failed image scan did not, so a host that hit both reported
// "covered 1 of 2" while a whole stack's images had gone unexamined. Two
// independent blind spots, one of them silently discarded.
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
	// The host and one image scanned, one image failed, one stack never
	// enumerated.
	if partial.Covered != 2 || partial.Total != 4 {
		t.Errorf("coverage = %d/%d, want 2/4", partial.Covered, partial.Total)
	}
}

// The same loss on the other pair: every image scanned, but neither the
// unparsed stack nor the failed container enumeration alone tells the whole
// story of what was missed.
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

// withBrokenProject appends a project whose config file cannot be parsed to a
// `docker compose ls` payload.
func withBrokenProject(lsJSON string) string {
	return strings.TrimSuffix(lsJSON, "]") +
		`,{"Name":"broken","ConfigFiles":"/nonexistent/docker-compose.yml"}]`
}

// Every image failing is not a partial result, it is a failed one. It must be
// an ordinary error so the axis drops out of scoring entirely: a Degraded
// domain is still scored, and would hand back the false 100 all over again.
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

// A host with no containers has no image vulnerabilities, that is a
// clean Done.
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

// Trivy pulls from a remote registry when it cannot read an image locally, so
// an unbounded scan can hang for as long as the network allows.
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
	// One finding per remediation class.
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
	// High, from its own group.
	if fixed.Severity != model.SeverityHigh {
		t.Errorf("severity = %v, want high", fixed.Severity)
	}

	// Vulnerabilities with no upstream fix are Unavailable: set at the
	// source, no post-scan override band-aid.
	unfixed := byID["cve.unpatched-image"]
	if unfixed.Remediation != model.RemediationUnavailable {
		t.Errorf("unpatched group should be Unavailable, got %v", unfixed.Remediation)
	}
	if unfixed.Severity != model.SeverityHigh {
		t.Errorf("severity = %v, want high", unfixed.Severity)
	}
}

// Aggregating means no finding may be named after a single
// vulnerability, because there is no remediation at that granularity.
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

// An image whose vulnerabilities are ALL unfixed must still produce a
// finding. Aggregating them away would make the host look clean, which is
// the same "couldn't look means nothing there" lie this domain told once
// before, reached from the other direction.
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
	// Severity must survive aggregation, or `hostveil scan` stops exiting
	// non-zero for an image whose only Critical has no patch.
	if fs[0].Severity != model.SeverityHigh {
		t.Errorf("severity = %v, want high", fs[0].Severity)
	}
}

// A clean image produces nothing at all.
func TestCleanImageProducesNoFindings(t *testing.T) {
	fs, err := parseTrivy([]byte(`{"Results":[]}`), target{image: "redis:7", service: "cache", file: "f", project: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("expected no findings for a clean image, got %d", len(fs))
	}
}

// The named-worst list feeds a description that would otherwise reshuffle on
// every scan (Go map order) and read as a change that never happened.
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
	// Only a bounded handful is named; the TUI detail view does not scroll.
	if !strings.Contains(first[0].Description, "and 7 more") {
		t.Errorf("description should say how many were not named, got %q", first[0].Description)
	}
	if got := first[0].Evidence["count"]; got != "12" {
		t.Errorf("count = %q, want 12", got)
	}
	if n := strings.Count(first[0].Evidence["cves"], "CVE-"); n != 12 {
		t.Errorf("evidence should carry all 12 CVE IDs, got %d", n)
	}
	// clirender's wrap splits on whitespace, so the separator must contain a
	// space or the list becomes one unbreakable word.
	if strings.Contains(first[0].Evidence["cves"], ",CVE") {
		t.Error("CVE list must be separated by comma+space")
	}
}

// Two images whose services share a name in different projects must not
// collide on Key(), which would silently dedup one image out of the report.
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
	// The fix needs the bare service name for `docker compose pull <svc>`.
	if a[0].Metadata["service"] != "db" {
		t.Errorf("metadata service = %q, want the unqualified db", a[0].Metadata["service"])
	}
}

// rollupOf returns the single cve.outdated-image finding in fs, or fails.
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

// The rollup's severity comes from the worst *fixable* CVE. An unfixable Critical must not inflate a finding whose only
// remediation cannot touch it.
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

// With nothing fixable there is no action to offer, so there is no rollup:
// the per-CVE findings still stand on their own.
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

// A digest pin cannot be improved by pulling, and the accurate remediation
// (repin to a newer digest) needs data the report does not carry. The
// finding is still emitted: the image really is outdated, and hiding a real
// problem because its remediation is awkward is the worse failure.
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

// The regression test for the plumbing gap: Check iterates compose projects
// but used to drop Project.File one frame down, leaving the fix builder with
// no file to point docker compose at.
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
	// Project-qualified so two projects' same-named services stay distinct.
	if roll.Service != "stack/cache" {
		t.Errorf("rollup service = %q, want stack/cache", roll.Service)
	}
	if roll.Metadata["service"] != "cache" {
		t.Errorf("metadata service = %q, want the unqualified cache", roll.Metadata["service"])
	}
}

// One rollup per image.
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

// FuzzParseTrivy ensures untrusted scanner output never panics the parser.
func FuzzParseTrivy(f *testing.F) {
	f.Add([]byte(`{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-1"}]}]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`garbage`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseTrivy(data, target{image: "img", service: "svc", file: "f", project: "p"})
	})
}

// TestSummaryNamesEachSeverityOnce is the regression for what the four-level
// scale left behind here.
//
// summary() and evidence() each walked a severity list written out in this
// file. When Critical and High merged into one constant, both rows stayed
// and the same constant was read twice, so an image whose worst
// vulnerabilities were all top-severity described itself as "2 high, 2 high"
// and attached the same evidence key twice. Nothing failed; the count was
// right, said twice.
//
// The fix is that neither place enumerates the scale any more. This test
// exists so that a future change to the scale cannot reintroduce a copy of
// it: it counts occurrences, so it
// holds whatever the levels are called.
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

	// CRITICAL and HIGH both fold to the top level, so the count for it is 2
	// and it is stated once.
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

	// Verify Metadata["files"] is populated on compose targets.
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
