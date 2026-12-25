// Package compose audits every container on the host: Docker Compose services,
// containers started with `docker run`, and Podman Quadlet units.
package compose

import (
	"context"
	"maps"
	"regexp"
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
		gap = "cannot read " + check.ListPaths(unread) + "; Podman Quadlet units there were not " +
			"checked; re-run with sudo"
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
		return false, reason + "; no containers to check"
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
			cov.Missed(0, reason+"; Docker containers were not checked")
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
		cov.Missed(0, "cannot inspect containers started outside Compose; only Compose projects were "+
			"checked")
	}
	for _, c := range standalone {
		findings = append(findings, auditContainer(c)...)
	}

	if len(unparsed) > 0 {
		cov.Missed(len(unparsed), "cannot parse "+strings.Join(unparsed, ", ")+"; the services "+
			"in it were not checked")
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
		f.HowToFix = "This container was started with `docker run`, so there is no Compose file to " +
			"edit. Create it again with the corrected option, or move it to a Compose file so that " +
			"Hostveil can fix it. " + f.HowToFix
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
		model.WithDescription("Privileged mode gives the container almost all of root's powers on "+
			"the host. An attacker who takes over the container can take over the host."),
		model.WithHowToFix("Remove `privileged: true`. If the container needs one specific "+
			"capability, add only that one with `cap_add`."),
	), true
}

func ruleDockerSocket(s compose.Service) (model.Finding, bool) {
	if isReadOnlySocketProxy(s) {
		return model.Finding{}, false
	}
	for _, v := range s.Volumes {
		src := strings.TrimSuffix(v.Source, "/")
		if src == "/var/run/docker.sock" || src == "/run/docker.sock" {
			return f("ds016", "Container has the Docker socket", model.SeverityHigh, model.RemediationReview, s.Name,
				model.WithDescription("A container with the Docker socket can create other "+
					"containers and mount any directory of the host. That is the same as root on the "+
					"host, even if the socket is mounted read-only."),
				model.WithHowToFix("Remove the docker.sock volume. If the container needs Docker, "+
					"use a socket proxy that allows only the API calls it needs."),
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
	return exposedImage(s, datastoreImages, "ds018", "Database is open on all network interfaces",
		"Anyone who can reach this host on the network can connect to this database or cache, and "+
			"with a public IP that includes the internet. Many databases have no password by "+
			"default, so anyone could read, change or delete the data.",
		"Publish the port on 127.0.0.1 only (e.g. `127.0.0.1:6379:6379`) and set a strong password.")
}

var adminPanelImages = map[string]bool{
	"portainer": true, "portainer-ce": true, "portainer-ee": true,
	"phpmyadmin": true, "adminer": true, "mongo-express": true,
	"ollama": true, "n8n": true, "coolify": true, "dokploy": true,
	"komodo-core": true, "nginx-proxy-manager": true,
	"dockge": true, "arcane": true, "dockhand": true,
}

func ruleExposedAdminPanel(s compose.Service) (model.Finding, bool) {
	return exposedImage(s, adminPanelImages, "ds019", "Admin panel is open on all network interfaces",
		"Anyone who can reach this host on the network can open this admin panel, and with a public "+
			"IP that includes the internet. An attacker with a leaked password or a known bug in the "+
			"panel could take over everything it manages.",
		"Publish the port on 127.0.0.1 only and connect over a VPN or an SSH tunnel, or put the "+
			"panel behind a reverse proxy with a login.")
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
	return f("dr001", "Container uses the host's network", model.SeverityHigh, model.RemediationReview, s.Name,
		model.WithDescription("With `network_mode: host`, the container can open any port on the "+
			"host and connect to services that listen only on 127.0.0.1."),
		model.WithHowToFix("Remove `network_mode: host` and publish only the ports the service needs."),
	), true
}

func ruleHostPid(s compose.Service) (model.Finding, bool) {
	if s.Pid != "host" {
		return model.Finding{}, false
	}
	return f("ds020", "Container shares the host's processes", model.SeverityHigh, model.RemediationReview, s.Name,
		model.WithDescription("With `pid: host`, the container can see every process on the host and "+
			"send signals to it. An attacker in the container can read passwords from their command "+
			"lines and environment variables, or stop them."),
		model.WithHowToFix("Remove `pid: host` unless this is a monitoring tool that has to see the "+
			"host's processes. If it only needs to see one other container, use `pid: "+
			"\"service:NAME\"`."),
	), true
}

func ruleHostIpc(s compose.Service) (model.Finding, bool) {
	if s.Ipc != "host" {
		return model.Finding{}, false
	}
	return f("ds021", "Container shares the host's shared memory", model.SeverityMedium, model.RemediationReview, s.Name,
		model.WithDescription("With `ipc: host`, the container shares memory with programs on the "+
			"host. An attacker in the container could read or change the data those programs keep "+
			"there."),
		model.WithHowToFix("Remove `ipc: host`. If two containers need to share memory, use `ipc: "+
			"\"service:NAME\"` so that only those two do."),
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
			return f("ds017", "Container can write to a sensitive host directory", model.SeverityHigh, model.RemediationReview, s.Name,
				model.WithDescription("An attacker in the container can change files on the host, "+
					"for example by adding an SSH key or a cron job to keep access."),
				model.WithHowToFix("Mount only the subdirectory the service needs. If the service "+
					"does not write to it, add `:ro` to make it read-only."),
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
			return f("ds005", "Container has a dangerous Linux capability", model.SeverityHigh, model.RemediationReview, s.Name,
				model.WithDescription("Some capabilities, such as SYS_ADMIN or SYS_MODULE, let a "+
					"container change the kernel or the host's devices. An attacker can use them to "+
					"break out of the container."),
				model.WithHowToFix("Remove the capability from `cap_add` unless the service needs it."),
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
	return f("ds006", "Container does not set no-new-privileges", model.SeverityMedium, model.RemediationAuto, s.Name,
		model.WithDescription("Without `no-new-privileges`, a program in the container can gain root "+
			"inside it through a setuid file, which runs with its owner's rights."),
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
		model.WithDescription("An attacker who breaks out of this container is root on the host. "+
			"Most services do not need root."),
		model.WithHowToFix("If the image supports it, set a `user:` other than root (e.g. "+
			"`1000:1000`)."),
	), true
}

func rulePortAllInterfaces(s compose.Service) (model.Finding, bool) {
	// The datastore and admin-panel rules already report this port.
	if datastoreImages[imageBasename(s.Image)] || adminPanelImages[imageBasename(s.Image)] {
		return model.Finding{}, false
	}
	for _, p := range s.Ports {
		if p.ExposedOnAllInterfaces() {
			return f("dr002", "Port is open on all network interfaces", model.SeverityMedium, model.RemediationAuto, s.Name,
				model.WithDescription("Anyone on a network this host is connected to can reach this "+
					"port. With a public IP, that includes the internet."),
				model.WithHowToFix("If only this host or a reverse proxy uses the service, publish "+
					"the port on 127.0.0.1 only (e.g. `127.0.0.1:8080:80`)."),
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
	return f("ds008", "No restart policy", model.SeverityLow, model.RemediationAuto, s.Name,
		model.WithDescription("Without a restart policy, the service stays down after a crash or a "+
			"reboot."),
		model.WithHowToFix("Add `restart: unless-stopped` so the service starts again on its own."),
	), true
}

func ruleNoHealthcheck(s compose.Service) (model.Finding, bool) {
	if s.Healthcheck != nil && !s.Healthcheck.Disabled() {
		return model.Finding{}, false
	}
	return f("ds012", "No healthcheck", model.SeverityLow, model.RemediationManual, s.Name,
		model.WithDescription("Without a healthcheck, Docker shows a container as running even when "+
			"the service inside has stopped responding."),
		model.WithHowToFix("Add a `healthcheck:` that tests whether this service responds."),
	), true
}

func ruleNoResourceLimits(s compose.Service) (model.Finding, bool) {
	hasMem := s.MemLimit != "" || (s.Deploy != nil && s.Deploy.Resources.Limits.Memory != "")
	if hasMem {
		return model.Finding{}, false
	}
	return f("ds010", "No memory limit", model.SeverityLow, model.RemediationReview, s.Name,
		model.WithDescription("Without a memory limit, one container can use up the host's memory "+
			"and take other services down."),
		model.WithHowToFix("Set a memory limit, e.g. `mem_limit: 512m`, or "+
			"`deploy.resources.limits.memory`."),
	), true
}

func ruleWritableRootFS(s compose.Service) (model.Finding, bool) {
	if s.ReadOnly {
		return model.Finding{}, false
	}
	return f("ds022", "Container can write to its whole filesystem", model.SeverityLow, model.RemediationReview, s.Name,
		model.WithDescription("An attacker in the container can change its programs and leave tools "+
			"behind until the container is recreated."),
		model.WithHowToFix("Add `read_only: true`, and mount `tmpfs` on the directories the service "+
			"writes to, usually /tmp and /run. The logs show which other directories it needs."),
	), true
}

func ruleSeccompUnconfined(s compose.Service) (model.Finding, bool) {
	for _, opt := range s.SecurityOpt {
		if normalizeSecurityOpt(opt) == "seccomp:unconfined" {
			return f("ds023", "Container turns off the seccomp filter", model.SeverityHigh, model.RemediationReview, s.Name,
				model.WithDescription("Docker's seccomp filter blocks system calls (requests to the "+
					"kernel) that containers rarely need. Without it, an attacker in the container "+
					"has more ways to attack the kernel."),
				model.WithHowToFix("Remove `seccomp:unconfined`. If the application needs a blocked "+
					"system call, use a profile that allows only that one.")), true
		}
	}
	return model.Finding{}, false
}

func ruleAppArmorUnconfined(s compose.Service) (model.Finding, bool) {
	for _, opt := range s.SecurityOpt {
		if normalizeSecurityOpt(opt) == "apparmor:unconfined" {
			return f("ds024", "Container turns off its AppArmor profile", model.SeverityMedium, model.RemediationReview, s.Name,
				model.WithDescription("AppArmor limits which files and kernel features a container "+
					"can use. Without it, an attacker in the container can do more."),
				model.WithHowToFix("Remove `apparmor:unconfined`, or set an AppArmor profile made "+
					"for this application.")), true
		}
	}
	return model.Finding{}, false
}

func ruleHostUserNamespace(s compose.Service) (model.Finding, bool) {
	if strings.EqualFold(strings.TrimSpace(s.UsernsMode), "host") {
		return f("ds026", "Container opts out of user-namespace remapping", model.SeverityMedium, model.RemediationReview, s.Name,
			model.WithDescription("When Docker's user-namespace remapping is on, root in a container "+
				"is an ordinary user on the host. `userns_mode: host` turns that off for this "+
				"container, so its root is the host's root."),
			model.WithHowToFix("Check that the image works with remapping, then remove `userns_mode: "+
				"host`.")), true
	}
	return model.Finding{}, false
}

// variableRef is a value that is one unbraced Compose variable.
var variableRef = regexp.MustCompile(`^\$[A-Za-z_][A-Za-z0-9_]*$`)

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
		// NAME_FILE holds the path of a mounted secret, and $NAME is a reference
		// like ${NAME}.
		if (strings.HasSuffix(strings.ToUpper(k), "_FILE") && strings.HasPrefix(v, "/")) || variableRef.MatchString(v) {
			continue
		}
		return f("dr005", "Password or key written in the Compose file", model.SeverityHigh, model.RemediationReview, s.Name,
			model.WithDescription("Anyone who can read the Compose file can read this secret, and it "+
				"is copied to backups and git along with the file."),
			model.WithHowToFix("Move the value to a `.env` file or a Docker secret. With a `.env` "+
				"file, use `${VAR}` in the Compose file."),
			model.WithEvidence("variable", k),
		), true
	}
	return model.Finding{}, false
}

func ruleEnvFile(s compose.Service) (model.Finding, bool) {
	if len(s.EnvFile) == 0 {
		return model.Finding{}, false
	}
	return f("dr004", "Service reads secrets from an env_file", model.SeverityLow, model.RemediationReview, s.Name,
		model.WithDescription("An env_file often contains passwords. Other accounts on this host may "+
			"be able to read it, and it can end up in git or in backups."),
		model.WithHowToFix("Make the env_file readable only by its owner (`chmod 0600`). Keep it out "+
			"of git and out of backups that leave this host."),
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
