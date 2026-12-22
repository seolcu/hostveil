// Package cve scans the host's packages and container images for known
// vulnerabilities with Trivy. Without Trivy the domain is Skipped.
package cve

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/compose"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// Checker scans container images for known vulnerabilities via Trivy.
type Checker struct {
	// Cache holds Trivy reports between scans (see resultCache). Nil turns it
	// off.
	Cache Store
}

// New returns a CVE checker without a cache.
func New() *Checker { return &Checker{} }

// NewCached returns a checker that keeps reports in store.
func NewCached(store Store) *Checker { return &Checker{Cache: store} }

// Source identifies the CVE domain.
func (*Checker) Source() model.Source { return model.SourceCVE }

// Available requires Trivy. The host's packages can be scanned without Docker.
func (*Checker) Available(_ context.Context, env platform.Env) (bool, string) {
	if !platform.Has(env.Runner, "trivy") {
		return false, "Trivy not installed: CVE scan skipped (install it to enable vulnerability scanning)"
	}
	return true, ""
}

// Check scans the host's packages and every compose and standalone image. Some
// targets failing makes the domain Degraded. All of them failing is an ordinary
// error, because a Degraded domain is still scored.
func (c *Checker) Check(ctx context.Context, env platform.Env) ([]model.Finding, error) {
	cache := &resultCache{store: c.Cache}
	if cache.store != nil {
		cache.prepare(ctx, env.Runner)
		defer cache.prune()
	}
	var cov check.Coverage
	host, hostErr := scanHost(ctx, env.Runner, cache)
	if hostErr != nil {
		cov.Missed(1, fmt.Sprintf("cannot scan the host's packages: %v", hostErr))
	} else {
		cov.Covered(1)
	}

	// A host without docker has no images, which is a complete answer. A daemon
	// that does not respond is a gap.
	if ok, reason := platform.DockerReachable(ctx, env.Runner); !ok {
		if !platform.Has(env.Runner, "docker") {
			if hostErr != nil {
				return nil, hostErr
			}
			return host, nil
		}
		if hostErr != nil {
			return nil, fmt.Errorf("%v, and %s", hostErr, reason)
		}
		cov.Missed(0, reason+"; images were not scanned")
		return host, cov.Err()
	}

	projects, unparsed, discoverErr := compose.Discover(ctx, env.Runner)
	if discoverErr != nil {
		cov.Missed(0, "cannot enumerate Compose projects; compose images were not scanned")
	}

	var targets []target
	scanned := map[string]bool{}
	add := func(t target) {
		if t.image == "" || scanned[t.image] {
			return
		}
		scanned[t.image] = true
		targets = append(targets, t)
	}

	for _, p := range projects {
		for _, name := range p.ServiceNames() {
			svc := p.Services[name]
			add(target{image: svc.Image, service: svc.Name, file: p.File, files: p.Files, project: p.Name})
		}
	}

	// Images of containers no compose file describes. A failure to list them is
	// reported apart from the image counts.
	standalone, enumErr := compose.DiscoverContainers(ctx, env.Runner)
	for _, c := range standalone {
		add(target{image: c.Service.Image, service: c.Name, standalone: true})
	}

	findings, failed, firstErr := scanAll(ctx, env.Runner, targets, cache)
	findings = append(host, findings...)
	attempted := len(targets)

	// Nothing was covered, so this must not be a PartialError.
	if hostErr != nil && failed == attempted {
		if attempted == 0 {
			if discoverErr != nil {
				return nil, fmt.Errorf("%v; %w", hostErr, discoverErr)
			}
			return nil, hostErr
		}
		return nil, fmt.Errorf("no image could be scanned: %w", firstErr)
	}

	cov.Covered(attempted - failed)
	if failed > 0 {
		cov.Missed(failed, fmt.Sprintf("some images could not be scanned (first failure: %v)", firstErr))
	}
	// These images are absent from attempted.
	if len(unparsed) > 0 {
		cov.Missed(len(unparsed), "cannot parse compose file(s): "+strings.Join(unparsed, ", ")+
			"; images defined there were not scanned")
	}
	// No count: the images that could not be listed are unknown.
	if enumErr != nil {
		cov.Missed(0, "scanned compose images only; cannot enumerate containers started outside Compose")
	}
	return findings, cov.Err()
}

// target is one image to scan and where it came from. standalone marks a
// container no compose file describes.
type target struct {
	image      string
	service    string
	file       string
	files      []string
	project    string
	standalone bool
}

// scanParallelism bounds how many Trivy processes run at once. Trivy is CPU- and
// IO-heavy, and one process per image would overload a small VPS.
const scanParallelism = 4

// dbTimeout bounds the vulnerability-DB download in warmCache.
const dbTimeout = 5 * time.Minute

// memoryCache makes a Trivy process keep its analysis cache in memory. The
// filesystem cache is a single-writer BoltDB, and a process that loses the race
// for its lock exits with an error, which would leave images unscanned. Warming
// the cache first does not help, because the contention is over the lock.
var memoryCache = []string{"--cache-backend", "memory"}

// warmCache downloads the vulnerability DB before the parallel scans, which would
// otherwise race to download it and fail.
//
// It passes memoryCache to find out whether this Trivy supports it: an unknown
// backend fails at once. That failure and a failed download have the same answer,
// scanning one image at a time. The DB is written to disk either way.
func warmCache(ctx context.Context, r platform.CommandRunner) error {
	ctx, cancel := context.WithTimeout(ctx, dbTimeout+time.Minute)
	defer cancel()

	args := append([]string{"image", "--download-db-only",
		"--timeout", dbTimeout.String(), "--quiet", "--no-progress"}, memoryCache...)
	_, err := r.Run(ctx, "trivy", args...)
	return err
}

// scanAll scans every target with bounded concurrency and returns the merged
// findings, how many failed, and the first failure. Results are collected by index
// so the order does not depend on which process finishes first.
func scanAll(ctx context.Context, r platform.CommandRunner, targets []target, cache *resultCache) (findings []model.Finding, failed int, firstErr error) {
	type result struct {
		findings []model.Finding
		err      error
	}
	results := make([]result, len(targets))

	// One target races nothing, so it uses the shared cache. Several run in
	// parallel only when Trivy accepted the memory cache and the DB is on disk.
	cacheArgs, parallelism := []string(nil), 1
	if len(targets) > 1 && cache.warmed(ctx, r) {
		cacheArgs, parallelism = memoryCache, scanParallelism
	}

	var wg sync.WaitGroup
	slots := make(chan struct{}, parallelism)
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()

			// check.runOne's recover does not reach this goroutine, so a panic
			// here would end the process.
			defer func() {
				if p := recover(); p != nil {
					results[i] = result{err: fmt.Errorf("panic scanning %s: %v", t.image, p)}
				}
			}()

			fs, err := scanImage(ctx, r, cacheArgs, t, cache)
			if err == nil && t.standalone {
				fs = demoteToManual(fs)
			}
			results[i] = result{findings: fs, err: err}
		}()
	}
	wg.Wait()

	for _, res := range results {
		if res.err != nil {
			failed++
			if firstErr == nil {
				firstErr = res.err
			}
			continue
		}
		findings = append(findings, res.findings...)
	}
	return findings, failed, firstErr
}

type trivyReport struct {
	Results []struct {
		Vulnerabilities []trivyVuln `json:"Vulnerabilities"`
	} `json:"Results"`
}

type trivyVuln struct {
	VulnerabilityID  string `json:"VulnerabilityID"`
	PkgName          string `json:"PkgName"`
	InstalledVersion string `json:"InstalledVersion"`
	FixedVersion     string `json:"FixedVersion"`
	Status           string `json:"Status"`
	Severity         string `json:"Severity"`
	Title            string `json:"Title"`
	PrimaryURL       string `json:"PrimaryURL"`
	// CVSS is each source's scoring, keyed by source ("nvd", "ghsa", ...).
	// severityOf reads the vectors.
	CVSS map[string]cvssScore `json:"CVSS,omitempty"`
}

type cvssScore struct {
	V3Vector  string `json:"V3Vector,omitempty"`
	V40Vector string `json:"V40Vector,omitempty"`
}

// hostSkipDirs limits the host scan to the operating system's package databases.
// Container images are scanned separately.
var hostSkipDirs = []string{"/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp", "/var/lib/docker",
	"/var/lib/containerd", "/var/lib/rancher", "/var/log", "/home", "/root", "/srv", "/mnt", "/media", "/snap"}

// scanHost scans the operating system's installed packages. It reports only
// vulnerabilities the distribution has not published a fix for: a published fix
// is a pending update, which the updates domain already charges.
func scanHost(ctx context.Context, r platform.CommandRunner, cache *resultCache) ([]model.Finding, error) {
	ctx, cancel := context.WithTimeout(ctx, imageTimeout+time.Minute)
	defer cancel()

	args := []string{"rootfs", "--scanners", "vuln", "--pkg-types", "os",
		"--severity", "CRITICAL,HIGH,MEDIUM",
		"--timeout", imageTimeout.String(),
		"--format", "json", "--quiet", "--no-progress"}
	for _, d := range hostSkipDirs {
		args = append(args, "--skip-dirs", d)
	}
	args = append(args, "/")

	key := ""
	if cache.enabled() {
		if digest := hostDigest(hostPackageDBs); digest != "" {
			key = cache.key("host", digest, args)
		}
	}
	return runTrivy(ctx, r, cache, key, args, parseHostTrivy)
}

// runTrivy returns the findings for one report, from the cache when key names a
// stored one. An empty key bypasses the cache.
func runTrivy(ctx context.Context, r platform.CommandRunner, cache *resultCache, key string, args []string, parse func([]byte) ([]model.Finding, error)) ([]model.Finding, error) {
	if key != "" {
		if out, ok := cache.get(key); ok {
			if fs, err := parse(out); err == nil {
				return fs, nil
			}
		}
	}
	out, err := r.Run(ctx, "trivy", args...)
	if err != nil {
		return nil, err
	}
	fs, err := parse(out)
	if err == nil && key != "" {
		cache.put(key, out)
	}
	return fs, err
}

// hostDeclined are the statuses of vulnerabilities the distribution has decided
// not to fix, or not yet. An operator cannot act on them.
var hostDeclined = map[string]bool{"will_not_fix": true, "fix_deferred": true}

func parseHostTrivy(out []byte) ([]model.Finding, error) {
	var report trivyReport
	if err := json.Unmarshal(out, &report); err != nil {
		return nil, fmt.Errorf("decode trivy output for the host: %w", err)
	}
	var unpatched group
	seen := map[string]bool{}
	pkgs := map[string]bool{}
	for _, res := range report.Results {
		for _, v := range res.Vulnerabilities {
			if v.VulnerabilityID == "" || v.FixedVersion != "" || hostDeclined[v.Status] || seen[v.VulnerabilityID] {
				continue
			}
			seen[v.VulnerabilityID] = true
			unpatched.add(v)
			if v.PkgName != "" {
				pkgs[v.PkgName] = true
			}
		}
	}
	if unpatched.empty() {
		return nil, nil
	}
	names := slices.Sorted(maps.Keys(pkgs))
	opts := []model.FindingOption{
		model.WithDescription(fmt.Sprintf("Installed packages carry %d vulnerabilit%s your distribution has not published a fix for (%s), in %s. Most severe: %s. Run with --json for the full list.",
			len(unpatched.ids), plural(len(unpatched.ids)), unpatched.summary(), firstNamed(names), firstNamed(unpatched.sorted()))),
		model.WithHowToFix("There is no distribution update to install. Check whether the software's own project publishes fixed releases or a package repository (Caddy, nginx and Docker all do), or whether the vulnerable component is reachable in your setup at all."),
		model.WithEvidence("packages", strings.Join(names, ", ")),
	}
	opts = append(opts, unpatched.evidence()...)
	return []model.Finding{model.NewFinding("cve.unpatched-host",
		"Host packages have vulnerabilities your distribution has not fixed",
		unpatched.worst(), model.SourceCVE, model.RemediationUnavailable, opts...)}, nil
}

// imageTimeout bounds a single scan, because Trivy may fetch its database or the
// image over the network. Trivy gets it as a flag for a readable error, and the
// context ends the process if it hangs.
const imageTimeout = 5 * time.Minute

// demoteToManual marks findings for a container with no compose file. The fix for
// cve.outdated-image runs `docker compose -f <file> pull <service>`, which needs
// one.
func demoteToManual(fs []model.Finding) []model.Finding {
	for i := range fs {
		fs[i].Remediation = model.RemediationManual
		// fix.WhyNoFix has no answer for these IDs, because a compose service does
		// have a fix for them.
		fs[i].WhyNoFix = "This container was started with `docker run`, so there is no compose file to pull through."
		fs[i].HowToFix = "This container was started with `docker run`, so Hostveil cannot update it for you. " +
			"Pull the image and recreate the container yourself. " + fs[i].HowToFix
		if fs[i].Evidence == nil {
			fs[i].Evidence = map[string]string{}
		}
		fs[i].Evidence["managed_by"] = "docker run"
	}
	return fs
}

// scanImage scans one image. cacheArgs selects Trivy's cache backend.
func scanImage(ctx context.Context, r platform.CommandRunner, cacheArgs []string, t target, cache *resultCache) ([]model.Finding, error) {
	ctx, cancel := context.WithTimeout(ctx, imageTimeout+time.Minute)
	defer cancel()

	base := []string{"image",
		"--severity", "CRITICAL,HIGH,MEDIUM",
		"--timeout", imageTimeout.String(),
		"--format", "json", "--quiet", "--no-progress"}

	// The cache backend is left out of the key, because the report does not
	// depend on it.
	key := ""
	if cache.enabled() {
		if id := imageID(ctx, r, t.image); id != "" {
			key = cache.key("image", id, base)
		}
	}

	args := slices.Concat(base, cacheArgs, []string{t.image})
	return runTrivy(ctx, r, cache, key, args, func(out []byte) ([]model.Finding, error) {
		return parseTrivy(out, t)
	})
}

func parseTrivy(out []byte, t target) ([]model.Finding, error) {
	var report trivyReport
	if err := json.Unmarshal(out, &report); err != nil {
		return nil, fmt.Errorf("decode trivy output for %s: %w", t.image, err)
	}

	// A newer image fixes one group and nothing fixes the other, so each group
	// is one finding with its own remediation.
	var fixable, unpatched group
	seen := map[string]bool{}
	for _, res := range report.Results {
		for _, v := range res.Vulnerabilities {
			if v.VulnerabilityID == "" || seen[v.VulnerabilityID] {
				continue
			}
			seen[v.VulnerabilityID] = true
			if v.FixedVersion != "" {
				fixable.add(v)
			} else {
				unpatched.add(v)
			}
		}
	}

	var findings []model.Finding
	if f, ok := outdatedFinding(t, fixable); ok {
		findings = append(findings, f)
	}
	if f, ok := unpatchedFinding(t, unpatched); ok {
		findings = append(findings, f)
	}
	return findings, nil
}

// group accumulates vulnerabilities that share one remediation.
type group struct {
	ids    []string
	counts map[model.Severity]int
	sevOf  map[string]model.Severity
}

func (g *group) add(v trivyVuln) {
	if g.counts == nil {
		g.counts = map[model.Severity]int{}
		g.sevOf = map[string]model.Severity{}
	}
	sev := severityOf(v)
	g.ids = append(g.ids, v.VulnerabilityID)
	g.counts[sev]++
	g.sevOf[v.VulnerabilityID] = sev
}

func (g *group) empty() bool { return len(g.ids) == 0 }

// sorted returns the group's CVE IDs worst first, ties broken by ID, so the
// description is stable between scans.
func (g *group) sorted() []string {
	out := slices.Clone(g.ids)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := g.sevOf[out[i]], g.sevOf[out[j]]
		if a != b {
			return a < b // the most severe is the lowest value
		}
		return out[i] < out[j]
	})
	return out
}

// worst returns the most severe level in this group. The other group's severity
// must not count, because this finding's remediation cannot touch it.
func (g *group) worst() model.Severity { return g.sevOf[g.sorted()[0]] }

// summary renders "12 high, 108 medium" for the severities present.
func (g *group) summary() string {
	var parts []string
	for _, s := range model.AllSeverities() {
		if n := g.counts[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(s.String())))
		}
	}
	return strings.Join(parts, ", ")
}

// maxNamed bounds how many CVEs or packages a description names, because the TUI's detail
// view does not scroll. Evidence has the full list.
const maxNamed = 5

func firstNamed(names []string) string {
	if len(names) <= maxNamed {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:maxNamed], ", ") + fmt.Sprintf(", and %d more", len(names)-maxNamed)
}

// evidence attaches the machine-readable detail. The CVE list is joined with ", "
// because clirender wraps on whitespace.
func (g *group) evidence() []model.FindingOption {
	opts := []model.FindingOption{
		model.WithEvidence("count", strconv.Itoa(len(g.ids))),
		model.WithEvidence("cves", strings.Join(g.sorted(), ", ")),
	}
	for _, s := range model.AllSeverities() {
		if n := g.counts[s]; n > 0 {
			opts = append(opts, model.WithEvidence(strings.ToLower(s.String()), strconv.Itoa(n)))
		}
	}
	return opts
}

// imageService qualifies the compose service with its project. Finding.Key() is
// source|id|service, so two projects that both have a service "db" would
// otherwise collide and one image would be dropped from the report.
func imageService(project, service string) string {
	if project == "" {
		return service
	}
	return project + "/" + service
}

func imageOpts(t target) []model.FindingOption {
	opts := []model.FindingOption{
		model.WithService(imageService(t.project, t.service)),
		model.WithEvidence("image", t.image),
		model.WithMetadata("file", t.file),
		model.WithMetadata("service", t.service),
		model.WithMetadata("project", t.project),
	}
	if len(t.files) > 0 {
		opts = append(opts, model.WithMetadata("files", strings.Join(t.files, model.PathListSeparator)))
	}
	return opts
}

// imageReferenceIsMutable reports whether re-pulling the reference could fetch
// different bytes. Only a digest is immutable: official images are rebuilt under
// exact-looking tags such as :15.2 too.
func imageReferenceIsMutable(image string) bool {
	return !strings.Contains(image, "@")
}

// outdatedFinding reports the vulnerabilities a newer image could fix.
func outdatedFinding(t target, g group) (model.Finding, bool) {
	if g.empty() {
		return model.Finding{}, false
	}

	rem := model.RemediationReview
	reference := "tag"
	howToFix := fmt.Sprintf("Re-pull the image and recreate the service: `docker compose -f %s pull %s && docker compose -f %s up -d %s`. This re-resolves the tag to whatever it points at now; it does not guarantee that every listed CVE is fixed.", t.file, t.service, t.file, t.service)
	if !imageReferenceIsMutable(t.image) {
		rem = model.RemediationManual
		reference = "digest"
		howToFix = "This service pins its image by digest, so pulling cannot change it. Find a newer digest whose base layer ships the patched packages and update the pin. Hostveil cannot compute which digest carries the fixes, so it will not guess."
	}

	opts := append(imageOpts(t),
		model.WithDescription(fmt.Sprintf("The image %s ships %d vulnerabilit%s that are already fixed upstream (%s). Most severe: %s. Run with --json for the full list.",
			t.image, len(g.ids), plural(len(g.ids)), g.summary(), firstNamed(g.sorted()))),
		model.WithHowToFix(howToFix),
		model.WithEvidence("reference", reference),
		model.WithEvidence("worst_cve", g.sorted()[0]),
	)
	opts = append(opts, g.evidence()...)

	return model.NewFinding("cve.outdated-image",
		"Image has vulnerabilities with published fixes",
		g.worst(), model.SourceCVE, rem, opts...), true
}

// unpatchedFinding reports the vulnerabilities with no fix yet. Without it, an
// image whose vulnerabilities are all unfixed would look clean.
func unpatchedFinding(t target, g group) (model.Finding, bool) {
	if g.empty() {
		return model.Finding{}, false
	}

	opts := append(imageOpts(t),
		model.WithDescription(fmt.Sprintf("The image %s ships %d vulnerabilit%s with no patched version available upstream (%s). Most severe: %s. Run with --json for the full list.",
			t.image, len(g.ids), plural(len(g.ids)), g.summary(), firstNamed(g.sorted()))),
		model.WithHowToFix("There is nothing to update to yet. Track the advisories, and consider whether the exposed component is reachable in your setup, whether a mitigation exists, or whether a differently-based image would carry less risk."),
	)
	opts = append(opts, g.evidence()...)

	return model.NewFinding("cve.unpatched-image",
		"Image has vulnerabilities with no fix available",
		g.worst(), model.SourceCVE, model.RemediationUnavailable, opts...), true
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

// severityOf is Trivy's severity on Hostveil's scale. High is capped at Medium
// when every CVSS vector says the vulnerability needs local access, a privilege or
// a user's action (see model.SeverityHigh). One vector that needs none of them
// keeps it High, no vector keeps Trivy's level, and nothing is raised.
func severityOf(v trivyVuln) model.Severity {
	sev := trivySeverity(v.Severity)
	if sev != model.SeverityHigh || len(v.CVSS) == 0 {
		return sev
	}
	known := false
	for _, score := range v.CVSS {
		for _, vec := range []string{score.V40Vector, score.V3Vector} {
			if vec == "" {
				continue
			}
			known = true
			if remoteAndUnauthenticated(vec) {
				return model.SeverityHigh
			}
		}
	}
	if !known {
		return sev
	}
	return model.SeverityMedium
}

// remoteAndUnauthenticated reports whether a CVSS v3 or v4 vector has AV:N, PR:N
// and UI:N.
func remoteAndUnauthenticated(vector string) bool {
	metrics := map[string]string{}
	for _, part := range strings.Split(vector, "/") {
		if k, val, ok := strings.Cut(part, ":"); ok {
			metrics[k] = val
		}
	}
	return metrics["AV"] == "N" && metrics["PR"] == "N" && metrics["UI"] == "N"
}

func trivySeverity(s string) model.Severity {
	switch strings.ToUpper(s) {
	case "CRITICAL", "HIGH":
		return model.SeverityHigh
	case "LOW":
		return model.SeverityLow
	default:
		return model.SeverityMedium
	}
}
