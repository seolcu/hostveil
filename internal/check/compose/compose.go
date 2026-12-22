// Package compose audits every container on the host: Docker Compose services,
// containers started with `docker run`, and Podman Quadlet units.
package compose

import (
	"context"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/compose"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
	"github.com/seolcu/hostveil/internal/secretkey"
)

// Checker audits discovered Docker Compose projects and Podman Quadlet units.
type Checker struct {
	// QuadletDirs overrides the systemd directories searched for Podman
	// Quadlet .container units, as globs. nil uses the default system and user paths.
	QuadletDirs []string
}

// New returns a compose Checker.
func New() *Checker { return &Checker{} }

func (c *Checker) quadletDirs() []string {
	if c.QuadletDirs != nil {
		return c.QuadletDirs
	}
	return defaultQuadletDirs
}

// quadlets returns the host's Quadlet units and, when Podman is installed to run
// them, why some could not be read.
func (c *Checker) quadlets(env platform.Env) (units []quadletUnit, gap string) {
	units, unread := discoverQuadlets(c.quadletDirs())
	if len(unread) > 0 && platform.Has(env.Runner, "podman") {
		gap = "cannot read " + check.ListPaths(unread) + "; Podman Quadlet units there were not audited; re-run with sudo"
	}
	return units, gap
}

// Source identifies the compose domain.
func (*Checker) Source() model.Source { return model.SourceCompose }

// Available requires a reachable Docker daemon or a Podman Quadlet unit file.
func (c *Checker) Available(ctx context.Context, env platform.Env) (bool, string) {
	if ok, reason := platform.DockerReachable(ctx, env.Runner); !ok {
		units, gap := c.quadlets(env)
		if len(units) > 0 {
			return true, ""
		}
		if gap != "" {
			return false, reason + "; " + gap
		}
		return false, reason + "; nothing to audit"
	}
	return true, ""
}

// Check audits every container on the host. Any of them can be privileged or
// publish a port, whether or not a compose file describes it.
func (c *Checker) Check(ctx context.Context, env platform.Env) ([]model.Finding, error) {
	var findings []model.Finding
	var cov check.Coverage
	quadlets, gap := c.quadlets(env)
	for _, q := range quadlets {
		findings = append(findings, auditQuadlet(q)...)
	}
	cov.Covered(len(quadlets))
	if gap != "" {
		cov.Missed(0, gap)
	}

	if ok, reason := platform.DockerReachable(ctx, env.Runner); !ok {
		if platform.Has(env.Runner, "docker") {
			cov.Missed(0, reason+": Docker's containers were not audited")
		}
		return findings, cov.Err()
	}

	projects, unparsed, err := compose.Discover(ctx, env.Runner)
	if err != nil {
		return nil, err
	}
	for _, p := range projects {
		for _, name := range p.ServiceNames() {
			svc := p.Services[name]
			for _, fnd := range auditService(svc) {
				// The image can declare a healthcheck too, unless the compose
				// service disables it.
				if fnd.ID == "compose.ds012" && !svc.Healthcheck.Disabled() && imageDeclaresHealthcheck(ctx, env.Runner, svc.Image) {
					continue
				}
				// Where the fix layer applies the change. "file" names the
				// project. "files" is every layer, because the file that decides
				// the setting may not be the first.
				fnd.Metadata = mergeMeta(fnd.Metadata, map[string]string{
					"file":    p.File,
					"files":   strings.Join(p.Files, model.PathListSeparator),
					"service": name,
				})
				findings = append(findings, fnd)
			}
		}
	}

	cov.Covered(len(projects))

	standalone, err := compose.DiscoverContainers(ctx, env.Runner)
	if err != nil {
		// The compose half was covered, so keep its findings. The containers
		// that could not be listed have no count.
		cov.Missed(0, "cannot inspect containers started outside Compose: audited compose projects only")
	}
	for _, c := range standalone {
		findings = append(findings, auditContainer(c)...)
	}

	if len(unparsed) > 0 {
		cov.Missed(len(unparsed), "cannot parse compose file(s): "+strings.Join(unparsed, ", ")+
			"; services defined there were not audited")
	}
	return findings, cov.Err()
}

// runtimeOnlyRules are the rules that also hold for a container described by
// `docker inspect` or a Quadlet unit. dr005 is excluded because the daemon reports
// the environment merged with the image's defaults and any env_file, so a secret
// there may not be hardcoded anywhere. dr004 is excluded because the daemon keeps
// no record of an env_file.
var runtimeOnlyRules = []rule{
	rulePrivileged,
	ruleDockerSocket,
	ruleExposedDatastore,
	ruleExposedAdminPanel,
	ruleHostNetwork,
	ruleHostPid,
	ruleHostIpc,
	ruleSensitiveHostMount,
	ruleDangerousCaps,
	ruleNoNewPrivileges,
	ruleRunsAsRoot,
	rulePortAllInterfaces,
	ruleNoRestart,
	ruleNoHealthcheck,
	ruleNoResourceLimits,
	ruleWritableRootFS,
	ruleSeccompUnconfined,
	ruleAppArmorUnconfined,
	ruleHostUserNamespace,
}

// auditContainer audits a container with no compose file behind it. Every
// finding is Manual, so Engine.classify never offers a fix that has no file to
// edit.
func auditContainer(c compose.Container) []model.Finding {
	var out []model.Finding
	for _, rule := range runtimeOnlyRules {
		f, ok := rule(c.Service)
		if !ok {
			continue
		}
		f.Remediation = model.RemediationManual
		// fix.WhyNoFix has no answer for these IDs, because a compose service does
		// have a fix for them.
		f.WhyNoFix = "This container was started with `docker run`, so there is no Compose file for Hostveil to edit."
		f.HowToFix = "This container was started with `docker run`, so there is no Compose file to edit. " +
			"Recreate it with the corrected flag, or move it into a compose file where Hostveil can fix it for you. " + f.HowToFix
		f.Evidence = mergeMeta(f.Evidence, map[string]string{"managed_by": "docker run"})
		out = append(out, f)
	}
	return out
}

func mergeMeta(base, add map[string]string) map[string]string {
	if base == nil {
		base = map[string]string{}
	}
	maps.Copy(base, add)
	return base
}

// auditService runs every rule against one service and returns its findings.
func auditService(s compose.Service) []model.Finding {
	var out []model.Finding
	for _, rule := range rules {
		if f, ok := rule(s); ok {
			out = append(out, f)
		}
	}
	return out
}

type rule func(compose.Service) (model.Finding, bool)

// rules is the ordered set of compose checks.
var rules = append(slices.Clone(runtimeOnlyRules), ruleInlineSecret, ruleEnvFile)

func f(id, title string, sev model.Severity, rem model.RemediationKind, svc string, opts ...model.FindingOption) model.Finding {
	base := []model.FindingOption{model.WithService(svc)}
	return model.NewFinding("compose."+id, title, sev, model.SourceCompose, rem, append(base, opts...)...)
}

func rulePrivileged(s compose.Service) (model.Finding, bool) {
	if !s.Privileged {
		return model.Finding{}, false
	}
	return f("ds001", "Container runs in privileged mode", model.SeverityHigh, model.RemediationReview, s.Name,
		model.WithDescription("Privileged mode gives the container almost all of the host's root capabilities. If it is compromised, the attacker effectively owns the host."),
		model.WithHowToFix("Remove `privileged: true`. If the container needs a specific capability, add just that one with `cap_add` instead."),
	), true
}

func ruleDockerSocket(s compose.Service) (model.Finding, bool) {
	if isReadOnlySocketProxy(s) {
		return model.Finding{}, false
	}
	for _, v := range s.Volumes {
		src := strings.TrimSuffix(v.Source, "/")
		if src == "/var/run/docker.sock" || src == "/run/docker.sock" {
			return f("ds016", "Docker socket mounted into container", model.SeverityHigh, model.RemediationReview, s.Name,
				model.WithDescription("Mounting the Docker socket lets the container create other containers and mount the host filesystem; it is equivalent to giving it root on the host, even read-only."),
				model.WithHowToFix("Remove the docker.sock volume. If the container needs Docker access, put a socket-proxy in front of it that allows only the specific API calls it needs."),
				model.WithEvidence("mount", v.Source),
			), true
		}
	}
	return model.Finding{}, false
}

// socketProxyWriteEnv lists the docker-socket-proxy environment flags that enable
// mutating or secret-exposing Docker API endpoints.
var socketProxyWriteEnv = map[string]bool{
	"POST": true, "EXEC": true, "AUTH": true, "BUILD": true, "COMMIT": true,
	"CONFIGS": true, "GRPC": true, "PLUGINS": true, "SECRETS": true,
	"SESSION": true, "SWARM": true, "SYSTEM": true, "VOLUMES": true,
}

func isReadOnlySocketProxy(s compose.Service) bool {
	base := imageBasename(s.Image)
	if base != "docker-socket-proxy" && base != "socket-proxy" {
		return false
	}
	for k, v := range s.Environment {
		if socketProxyWriteEnv[strings.ToUpper(k)] {
			val := strings.TrimSpace(strings.ToLower(v))
			if val == "1" || val == "true" || val == "yes" {
				return false
			}
		}
	}
	return true
}

var datastoreImages = map[string]bool{
	"redis": true, "mongo": true, "mongodb": true, "memcached": true,
	"elasticsearch": true, "couchdb": true, "etcd": true,
	"postgres": true, "mysql": true, "mariadb": true,
}

func ruleExposedDatastore(s compose.Service) (model.Finding, bool) {
	return exposedImage(s, datastoreImages, "ds018", "Datastore exposed on all network interfaces",
		"A database or cache published on 0.0.0.0 is reachable from the internet if the host has a public IP. Many datastores have no authentication by default, so anyone can read, wipe, or plant data: a common route to full host takeover.",
		"Bind the port to 127.0.0.1 (e.g. `127.0.0.1:6379:6379`) so only the host can reach it, and set a strong password. Do not expose datastores to the internet.")
}

var adminPanelImages = map[string]bool{
	"portainer": true, "portainer-ce": true, "portainer-ee": true,
	"phpmyadmin": true, "adminer": true, "mongo-express": true,
	"ollama": true, "n8n": true, "coolify": true, "dokploy": true,
	"komodo-core": true, "nginx-proxy-manager": true,
	"dockge": true, "arcane": true, "dockhand": true,
}

func ruleExposedAdminPanel(s compose.Service) (model.Finding, bool) {
	return exposedImage(s, adminPanelImages, "ds019", "Admin panel exposed on all network interfaces",
		"Management UIs like this one are high-value targets. Exposed to the internet they invite credential-stuffing and known-CVE exploitation that can hand over your whole stack.",
		"Bind the port to 127.0.0.1 and reach it over a VPN or SSH tunnel, or put it behind an authenticating reverse proxy.")
}

// exposedImage is ds018 and ds019: the service runs one of images and publishes a
// port on every interface. The port evidence is required by buildBindLoopback;
// without it the fix fails to build and classify demotes the finding to Manual.
func exposedImage(s compose.Service, images map[string]bool, id, title, desc, howToFix string) (model.Finding, bool) {
	if !images[imageBasename(s.Image)] {
		return model.Finding{}, false
	}
	for _, p := range s.Ports {
		if !p.ExposedOnAllInterfaces() {
			continue
		}
		return f(id, title, model.SeverityHigh, model.RemediationAuto, s.Name,
			model.WithDescription(desc),
			model.WithHowToFix(howToFix),
			model.WithEvidence("image", s.Image),
			model.WithEvidence("port", p.HostPort),
		), true
	}
	return model.Finding{}, false
}

func ruleHostNetwork(s compose.Service) (model.Finding, bool) {
	if s.NetworkMode != "host" {
		return model.Finding{}, false
	}
	return f("dr001", "Container uses host network mode", model.SeverityHigh, model.RemediationReview, s.Name,
		model.WithDescription("`network_mode: host` removes network isolation: the container shares the host's interfaces and can bind any port, bypassing Docker's published-port controls and your firewall assumptions."),
		model.WithHowToFix("Remove `network_mode: host` and publish only the specific ports the service needs."),
	), true
}

func ruleHostPid(s compose.Service) (model.Finding, bool) {
	if s.Pid != "host" {
		return model.Finding{}, false
	}
	return f("ds020", "Container shares the host PID namespace", model.SeverityHigh, model.RemediationReview, s.Name,
		model.WithDescription("`pid: host` lets the container see and signal every process on the host. A compromised container can read other processes' command lines and environment (which often carry credentials) and kill arbitrary services."),
		model.WithHowToFix("Remove `pid: host` unless the service is a monitoring agent that needs to observe host processes. If it only needs to see one other container, use `pid: \"service:NAME\"` instead."),
	), true
}

func ruleHostIpc(s compose.Service) (model.Finding, bool) {
	if s.Ipc != "host" {
		return model.Finding{}, false
	}
	return f("ds021", "Container shares the host IPC namespace", model.SeverityMedium, model.RemediationReview, s.Name,
		model.WithDescription("`ipc: host` shares the host's inter-process communication (shared memory, semaphores) with the container. A compromised container can read or tamper with shared memory used by host processes, including other containers' databases."),
		model.WithHowToFix("Remove `ipc: host`. If two containers need to share memory with each other, use `ipc: \"service:NAME\"` to share between just those two instead of with the whole host."),
	), true
}

var sensitiveHostPaths = []string{"/", "/etc", "/root", "/home", "/boot", "/proc", "/sys", "/run", "/var/run"}

func ruleSensitiveHostMount(s compose.Service) (model.Finding, bool) {
	for _, v := range s.Volumes {
		if !v.Bind || v.ReadOnly {
			continue
		}
		src := strings.TrimSuffix(v.Source, "/")
		if src == "" {
			src = "/"
		}
		if isSensitivePath(src) {
			return f("ds017", "Sensitive host path mounted read-write", model.SeverityHigh, model.RemediationReview, s.Name,
				model.WithDescription("A read-write bind mount of a sensitive host directory lets a compromised container tamper with host files, including adding SSH keys or cron jobs to gain persistence."),
				model.WithHowToFix("Mount only the exact subdirectory the service needs, and add `:ro` to make it read-only if the service does not write to it."),
				model.WithEvidence("mount", v.Source),
			), true
		}
	}
	return model.Finding{}, false
}

func isSensitivePath(src string) bool {
	return slices.Contains(sensitiveHostPaths, src) || strings.HasSuffix(src, "/.ssh")
}

var dangerousCaps = map[string]bool{
	"SYS_ADMIN": true, "NET_ADMIN": true, "SYS_RAWIO": true,
	"SYS_PTRACE": true, "SYS_MODULE": true, "ALL": true,
}

func ruleDangerousCaps(s compose.Service) (model.Finding, bool) {
	for _, c := range s.CapAdd {
		if dangerousCaps[strings.TrimPrefix(strings.ToUpper(c), "CAP_")] {
			return f("ds005", "Container adds a dangerous Linux capability", model.SeverityHigh, model.RemediationReview, s.Name,
				model.WithDescription("Capabilities like SYS_ADMIN or SYS_MODULE let a container manipulate the kernel or host devices, which can be escalated to a full container escape."),
				model.WithHowToFix("Remove the capability from `cap_add` unless the service truly needs it. Prefer granting the narrowest capability that works."),
				model.WithEvidence("capability", c),
			), true
		}
	}
	return model.Finding{}, false
}

func normalizeSecurityOpt(opt string) string {
	return strings.ReplaceAll(strings.ToLower(strings.ReplaceAll(opt, " ", "")), "=", ":")
}

func ruleNoNewPrivileges(s compose.Service) (model.Finding, bool) {
	for _, o := range s.SecurityOpt {
		norm := normalizeSecurityOpt(o)
		if norm == "no-new-privileges" || norm == "no-new-privileges:true" {
			return model.Finding{}, false
		}
	}
	return f("ds006", "Missing no-new-privileges hardening", model.SeverityMedium, model.RemediationAuto, s.Name,
		model.WithDescription("Without `no-new-privileges`, a process in the container can gain extra privileges through setuid binaries, widening the blast radius of a compromise."),
		model.WithHowToFix("Add `security_opt: [\"no-new-privileges:true\"]` to the service."),
	), true
}

func ruleRunsAsRoot(s compose.Service) (model.Finding, bool) {
	u := strings.TrimSpace(s.User)
	user, _, _ := strings.Cut(u, ":")
	user = strings.TrimSpace(user)
	if user != "" && user != "0" && !strings.EqualFold(user, "root") {
		return model.Finding{}, false
	}
	return f("ds009", "Container runs as root", model.SeverityMedium, model.RemediationReview, s.Name,
		model.WithDescription("Running as root inside the container means a container escape lands as root on the host. Most services do not need root."),
		model.WithHowToFix("Set a non-root `user:` (e.g. a UID like `1000:1000`) if the image supports it."),
	), true
}

func rulePortAllInterfaces(s compose.Service) (model.Finding, bool) {
	// The datastore and admin-panel rules already report this port.
	if datastoreImages[imageBasename(s.Image)] || adminPanelImages[imageBasename(s.Image)] {
		return model.Finding{}, false
	}
	for _, p := range s.Ports {
		if p.ExposedOnAllInterfaces() {
			return f("dr002", "Port published on all network interfaces", model.SeverityMedium, model.RemediationAuto, s.Name,
				model.WithDescription("A port bound to 0.0.0.0 is reachable from any network the host is on, including the internet if the host has a public IP. Only expose what needs to be public."),
				model.WithHowToFix("If the service is only used locally or behind a reverse proxy, bind the port to 127.0.0.1 (e.g. `127.0.0.1:8080:80`)."),
				model.WithEvidence("port", p.HostPort),
			), true
		}
	}
	return model.Finding{}, false
}

func ruleNoRestart(s compose.Service) (model.Finding, bool) {
	if r := strings.TrimSpace(s.Restart); r != "" && r != "no" {
		return model.Finding{}, false
	}
	return f("ds008", "No restart policy set", model.SeverityLow, model.RemediationAuto, s.Name,
		model.WithDescription("Without a restart policy the service stays down after a crash or reboot, which can silently take a security service (or your whole app) offline."),
		model.WithHowToFix("Add `restart: unless-stopped` so the service comes back automatically."),
	), true
}

func ruleNoHealthcheck(s compose.Service) (model.Finding, bool) {
	if s.Healthcheck != nil && !s.Healthcheck.Disabled() {
		return model.Finding{}, false
	}
	return f("ds012", "No healthcheck defined", model.SeverityLow, model.RemediationManual, s.Name,
		model.WithDescription("A healthcheck lets Docker detect a hung or broken container. Without one, a failed service can appear healthy while it is down."),
		model.WithHowToFix("Add a `healthcheck:` appropriate to the service (it depends on what the app exposes, so this cannot be filled in automatically)."),
	), true
}

func ruleNoResourceLimits(s compose.Service) (model.Finding, bool) {
	hasMem := s.MemLimit != "" || (s.Deploy != nil && s.Deploy.Resources.Limits.Memory != "")
	if hasMem {
		return model.Finding{}, false
	}
	return f("ds010", "No memory limit set", model.SeverityLow, model.RemediationReview, s.Name,
		model.WithDescription("Without a memory limit, one runaway or attacker-triggered container can exhaust host RAM and take every other service down with it."),
		model.WithHowToFix("Set a memory limit, e.g. `mem_limit: 512m` (Compose v2) or under `deploy.resources.limits.memory`."),
	), true
}

func ruleWritableRootFS(s compose.Service) (model.Finding, bool) {
	if s.ReadOnly {
		return model.Finding{}, false
	}
	return f("ds022", "Container filesystem is writable", model.SeverityLow, model.RemediationReview, s.Name,
		model.WithDescription("Without `read_only: true`, a compromised process can modify the container's own binaries and drop tools anywhere in its filesystem, making an intrusion easier to deepen and harder to spot."),
		model.WithHowToFix("Add `read_only: true` and mount `tmpfs` for the paths the service writes to (commonly /tmp and /run). Which paths those are depends on the app, so Hostveil offers /tmp and /run and leaves the rest to you after watching the logs."),
	), true
}

func ruleSeccompUnconfined(s compose.Service) (model.Finding, bool) {
	for _, opt := range s.SecurityOpt {
		if normalizeSecurityOpt(opt) == "seccomp:unconfined" {
			return f("ds023", "Container disables the seccomp syscall filter", model.SeverityHigh, model.RemediationReview, s.Name,
				model.WithDescription("seccomp:unconfined removes Docker's default syscall denylist, exposing a compromised container to kernel interfaces that are normally blocked."),
				model.WithHowToFix("Remove `seccomp:unconfined`, or replace it with a reviewed profile containing only the additional syscalls this application needs.")), true
		}
	}
	return model.Finding{}, false
}

func ruleAppArmorUnconfined(s compose.Service) (model.Finding, bool) {
	for _, opt := range s.SecurityOpt {
		if normalizeSecurityOpt(opt) == "apparmor:unconfined" {
			return f("ds024", "Container disables its AppArmor profile", model.SeverityMedium, model.RemediationReview, s.Name,
				model.WithDescription("apparmor:unconfined removes a host-enforced boundary around the container process and widens what a compromise can read or execute."),
				model.WithHowToFix("Remove `apparmor:unconfined`, or assign a reviewed application-specific AppArmor profile.")), true
		}
	}
	return model.Finding{}, false
}

func ruleHostUserNamespace(s compose.Service) (model.Finding, bool) {
	if strings.EqualFold(strings.TrimSpace(s.UsernsMode), "host") {
		return f("ds026", "Container shares the host user namespace", model.SeverityMedium, model.RemediationReview, s.Name,
			model.WithDescription("userns_mode: host disables user-namespace remapping for this service when the daemon uses it, making container root map directly to host root."),
			model.WithHowToFix("Remove `userns_mode: host` after confirming the image works with the daemon's user-namespace mapping.")), true
	}
	return model.Finding{}, false
}

func ruleInlineSecret(s compose.Service) (model.Finding, bool) {
	// The environment as written: a value substituted from .env or inlined from
	// an env_file is not in the compose file.
	env := s.Environment
	if s.RawEnvironment != nil {
		env = s.RawEnvironment
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := env[k]
		if !secretkey.Matches(k) || !secretkey.LooksLiteral(v) {
			continue
		}
		return f("dr005", "Hardcoded secret in compose environment", model.SeverityHigh, model.RemediationReview, s.Name,
			model.WithDescription("A secret written directly in the compose file is stored in plaintext, easily leaked via backups or version control, and shared with anyone who can read the file."),
			model.WithHowToFix("Move the value to a `.env` file or Docker secret and reference it as `${VAR}` in the compose file."),
			model.WithEvidence("variable", k),
		), true
	}
	return model.Finding{}, false
}

func ruleEnvFile(s compose.Service) (model.Finding, bool) {
	if len(s.EnvFile) == 0 {
		return model.Finding{}, false
	}
	return f("dr004", "Service loads secrets from an env_file", model.SeverityLow, model.RemediationReview, s.Name,
		model.WithDescription("Env files often hold credentials. Make sure the file is not world-readable and is excluded from version control and backups that leave the host."),
		model.WithHowToFix("Make the env_file readable only by its owner (`chmod 0600`) and keep it out of version control and off-host backups."),
		model.WithEvidence("env_files", strings.Join(s.EnvFile, model.PathListSeparator)),
	), true
}

// imageBasename returns the lowercase image name without registry, path, tag or
// digest ("docker.io/library/redis:7" is "redis").
func imageBasename(image string) string {
	if image == "" {
		return ""
	}
	name := image
	if slash := strings.LastIndex(name, "/"); slash >= 0 {
		name = name[slash+1:]
	}
	if i := strings.IndexAny(name, "@:"); i >= 0 {
		name = name[:i]
	}
	return strings.ToLower(name)
}
