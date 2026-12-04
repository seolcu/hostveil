// Package ports implements a native host listening-port checker. It reads
// the host's TCP listening sockets with `ss` and flags services bound to a
// non-loopback address: the natively-installed exposed database, admin
// panel, or app that the Compose-only exposure checks never see, because it
// isn't a container at all.
package ports

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/check/firewall"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// Checker reports host services listening on non-loopback addresses.
type Checker struct {
	RedisConfigPath        string
	CloudflaredConfigPaths []string
}

// New returns a ports checker.
func New() *Checker {
	return &Checker{
		RedisConfigPath: "/etc/redis/redis.conf",
		CloudflaredConfigPaths: []string{
			"/etc/cloudflared/config.yml",
			"/etc/cloudflared/config.yaml",
			"/root/.cloudflared/config.yml",
			"/root/.cloudflared/config.yaml",
		},
	}
}

// Source identifies the ports domain.
func (*Checker) Source() model.Source { return model.SourcePorts }

// Available requires the `ss` tool (iproute2); without it the domain is
// skipped cleanly.
func (*Checker) Available(_ context.Context, env platform.Env) (bool, string) {
	if !platform.Has(env.Runner, "ss") {
		return false, "ss (iproute2) is not installed"
	}
	return true, ""
}

// datastorePorts maps well-known datastore ports to a human name. Mirrors
// the datastore intuition the Compose checker encodes for images: a
// database reachable from the network is a top-tier exposure.
var datastorePorts = map[int]string{
	3306:  "MySQL/MariaDB",
	5432:  "PostgreSQL",
	6379:  "Redis",
	27017: "MongoDB",
	9200:  "Elasticsearch",
	9300:  "Elasticsearch (transport)",
	5984:  "CouchDB",
	11211: "Memcached",
	1433:  "Microsoft SQL Server",
	8086:  "InfluxDB",
	9042:  "Cassandra",
	2379:  "etcd",
	26257: "CockroachDB",
}

// adminPorts maps well-known admin/management-UI ports to a human name.
// Only single-purpose admin UIs whose default port is unambiguous belong
// here: Cockpit's 9090 is absent because Prometheus claims the same port,
// and a finding titled with the wrong product half the time teaches the
// user to ignore the whole domain.
var adminPorts = map[int]string{
	9000:  "Portainer",
	9443:  "Portainer (HTTPS)",
	10000: "Webmin",
	8006:  "Proxmox VE",
	11434: "Ollama",
	5678:  "n8n",
	9120:  "Komodo",
}

// Check reads listening TCP sockets and flags non-loopback exposure.
func (c *Checker) Check(ctx context.Context, env platform.Env) ([]model.Finding, error) {
	listeners, err := platform.Listeners(ctx, env.Runner)
	if err != nil {
		return nil, err
	}

	// Read once: whether the running firewall already refuses a port
	// decides whether a datastore listening on it is reachable at all, and
	// whether Hostveil can close it with a rule. ufw or firewalld: reading
	// only ufw reported ports a Fedora host's firewalld refused as reachable.
	shield := firewall.ReadShield(ctx, env.Runner)

	// Read VPN overlay interface addresses (Tailscale, WireGuard, NetBird,
	// ZeroTier). A socket bound explicitly to a VPN address is reachable only
	// over the overlay and is treated like loopback for public exposure.
	vpnAddrs := platform.VPNAddresses(ctx, env.Runner)

	var findings []model.Finding
	generic := map[int]platform.Listener{} // exposed, non-sensitive; deduped by port
	seenDS := map[int]bool{}               // avoid duplicate findings for v4+v6 of same port

	for _, l := range listeners {
		if l.Loopback() || isVPNBound(l.Addr, vpnAddrs) {
			continue
		}
		switch {
		case datastorePorts[l.Port] != "":
			if seenDS[l.Port] {
				continue
			}
			seenDS[l.Port] = true
			if shield.Blocks(l.Port) && l.Proc != dockerProxy {
				continue
			}
			findings = append(findings, exposedFinding(l, shield, "ports.exposed-datastore",
				"Datastore reachable from the network: "+datastorePorts[l.Port],
				"A database listening on a non-loopback address is reachable from every network this host is on. Datastores rarely need to accept remote connections directly; exposing one invites credential-stuffing and data theft.",
				model.SeverityHigh))
		case adminPorts[l.Port] != "":
			if seenDS[l.Port] {
				continue
			}
			seenDS[l.Port] = true
			if shield.Blocks(l.Port) && l.Proc != dockerProxy {
				continue
			}
			findings = append(findings, exposedFinding(l, shield, "ports.exposed-admin",
				"Admin panel reachable from the network: "+adminPorts[l.Port],
				"A management UI listening on a non-loopback address lets anyone who can reach this host attempt to log in and control your services. Bind it to localhost and reach it over an SSH tunnel or VPN.",
				model.SeverityHigh))
		default:
			if l.Port == 22 { // SSH is expected to be reachable; not a finding here
				continue
			}
			if _, dup := generic[l.Port]; !dup {
				generic[l.Port] = l
			}
		}
	}

	// Generic non-loopback listeners are only worth flagging when there is
	// no host firewall acting as a backstop: otherwise every expected web
	// server would be noise. When there is no firewall, surface them once,
	// aggregated, at low severity.
	//
	// If the firewall state cannot be read at all (its probes need root),
	// neither answer is safe: flagging would manufacture noise on a
	// firewalled host, and staying silent would hide real exposure. Say so
	// instead, and report the rest of the domain as partial.
	var partial *check.PartialError
	fwStatus, _ := firewall.Probe(ctx, env.Runner)
	if len(generic) > 0 {
		switch fwStatus {
		case firewall.StatusInactive:
			findings = append(findings, genericFinding(generic))
		case firewall.StatusUnknown:
			partial = &check.PartialError{
				Reason: "cannot read firewall state; re-run with sudo to judge whether open ports are shielded",
			}
		}
	}
	if c.RedisConfigPath != "" {
		if data, err := os.ReadFile(c.RedisConfigPath); err == nil {
			findings = append(findings, redisFindings(data, c.RedisConfigPath)...)
		}
	}
	for _, cfgPath := range c.CloudflaredConfigPaths {
		if data, err := platform.ReadFileBounded(cfgPath, 1<<20); err == nil {
			findings = append(findings, cloudflaredFindings(data, cfgPath)...)
		}
	}
	if partial != nil {
		return findings, partial
	}
	return findings, nil
}

func isVPNBound(addr string, vpnAddrs map[string]string) bool {
	if len(vpnAddrs) == 0 {
		return false
	}
	if i := strings.IndexByte(addr, '%'); i >= 0 {
		addr = addr[:i]
	}
	ip := net.ParseIP(strings.Trim(addr, "[]"))
	if ip == nil {
		return false
	}
	_, ok := vpnAddrs[ip.String()]
	return ok
}

func cloudflaredFindings(data []byte, path string) []model.Finding {
	routes, err := platform.ParseCloudflaredConfig(data)
	if err != nil {
		return nil
	}
	var out []model.Finding
	seen := map[string]bool{}
	for _, r := range routes {
		if r.AccessRequired {
			continue
		}
		port, ok := servicePort(r.Service)
		if !ok {
			continue
		}
		name := datastorePorts[port]
		if name == "" {
			name = adminPorts[port]
		}
		if name == "" {
			continue
		}
		key := r.Hostname + ":" + strconv.Itoa(port)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, model.NewFinding(
			"ports.tunnel-exposed",
			"Sensitive service published through Cloudflare Tunnel without Access: "+name,
			model.SeverityHigh,
			model.SourcePorts,
			model.RemediationManual,
			model.WithService(r.Hostname),
			model.WithDescription("Cloudflare Tunnel forwards public requests for "+r.Hostname+" to "+r.Service+" without originRequest.access.required enabled. Even when the service listens only on 127.0.0.1, anyone on the internet can reach it through the tunnel."),
			model.WithHowToFix("Enable a Cloudflare Access application policy for "+r.Hostname+" and set originRequest.access.required: true with your teamName and audTag in "+path+", or remove this ingress rule and reach "+name+" over a VPN."),
			model.WithWhyNoFix("Enabling Cloudflare Access requires a Zero Trust team name and application AUD tag from your Cloudflare account, which Hostveil cannot generate."),
			model.WithEvidence("config", path),
			model.WithEvidence("hostname", r.Hostname),
			model.WithEvidence("service", r.Service),
			model.WithEvidence("port", strconv.Itoa(port)),
		))
	}
	return out
}

func servicePort(raw string) (int, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return 0, false
	}
	_, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		return 0, false
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 {
		return 0, false
	}
	return p, true
}

func redisFindings(data []byte, path string) []model.Finding {
	bindSeen := false
	bindLoopback := false
	// Redis enables protected-mode by default unless explicitly set to no.
	protectedMode := "yes"
	configDisabled := false

	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		toks := splitRedisArgs(trimmed)
		if len(toks) == 0 {
			continue
		}
		switch strings.ToLower(toks[0]) {
		case "bind":
			if len(toks) < 2 {
				continue
			}
			bindSeen = true
			allLoopback := true
			for _, addr := range toks[1:] {
				if !isRedisLoopback(strings.TrimPrefix(addr, "-")) {
					allLoopback = false
					break
				}
			}
			bindLoopback = allLoopback
		case "protected-mode":
			if len(toks) >= 2 {
				protectedMode = strings.ToLower(toks[1])
			}
		case "rename-command":
			if len(toks) >= 3 && strings.EqualFold(toks[1], "CONFIG") {
				configDisabled = toks[2] == ""
			}
		}
	}

	var out []model.Finding
	add := func(id, title, desc, how string, kind model.RemediationKind) {
		out = append(out, model.NewFinding(id, title, model.SeverityMedium, model.SourcePorts, kind,
			model.WithDescription(desc), model.WithHowToFix(how), model.WithEvidence("config", path)))
	}
	if !bindSeen || !bindLoopback {
		add("ports.redis-bind", "Redis is configured to listen beyond loopback", "Redis should normally be reached by local applications or a private proxy. Every other network attached to the host should not reach it.", "Bind Redis to 127.0.0.1 in "+path+" after confirming no remote client connects directly.", model.RemediationReview)
	}
	if protectedMode == "no" {
		// Unlike its siblings, this carries no caveat: protected-mode yes is
		// Redis's own upstream default, and the fix only takes effect on the
		// next Redis restart (TakesEffectOn), so nothing live changes when it
		// is applied.
		add("ports.redis-protected-mode", "Redis protected mode is disabled", "Protected mode refuses unsafe remote access when authentication and binding are incomplete.", "Set protected-mode yes in "+path+".", model.RemediationAuto)
	}
	if !configDisabled {
		add("ports.redis-disable-config", "Redis exposes the CONFIG command", "A compromised Redis client can use CONFIG to rewrite runtime settings and persistence paths.", "Disable CONFIG with `rename-command CONFIG \"\"` in "+path+" after checking administration workflows.", model.RemediationReview)
	}
	return out
}

func splitRedisArgs(line string) []string {
	var out []string
	for i := 0; i < len(line); {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= len(line) {
			break
		}
		if line[i] == '"' || line[i] == '\'' {
			q := line[i]
			i++
			var sb strings.Builder
			for i < len(line) && line[i] != q {
				if line[i] == '\\' && i+1 < len(line) {
					sb.WriteByte(line[i+1])
					i += 2
					continue
				}
				sb.WriteByte(line[i])
				i++
			}
			if i < len(line) && line[i] == q {
				i++
			}
			out = append(out, sb.String())
			continue
		}
		start := i
		for i < len(line) && line[i] != ' ' && line[i] != '\t' {
			i++
		}
		out = append(out, line[start:i])
	}
	return out
}

func isRedisLoopback(addr string) bool {
	if strings.EqualFold(addr, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(addr, "[]"))
	return ip != nil && ip.IsLoopback()
}

// dockerProxy is the process Docker publishes a port through. Its traffic is
// accepted by Docker's own rules before ufw or firewalld sees it, so a rule
// in either neither shields it nor closes it, on a real Fedora 44 a
// published port answered from outside with firewalld running.
const dockerProxy = "docker-proxy"

func exposedFinding(l platform.Listener, shield firewall.Shield, id, title, desc string, sev model.Severity) model.Finding {
	opts := []model.FindingOption{
		// Attribute the finding to this specific listener so two different
		// exposed datastores (e.g. Redis and Postgres) get distinct Keys and
		// are each counted.
		model.WithService(listenerSubject(l)),
		model.WithDescription(desc),
		model.WithHowToFix(fmt.Sprintf("Bind %s to 127.0.0.1 instead of %s, or restrict access with a host firewall / VPN. If it must be remote, put it behind an authenticated reverse proxy.", portLabel(l), l.Addr)),
		model.WithEvidence("port", strconv.Itoa(l.Port)),
		model.WithEvidence("address", l.Addr),
	}
	if l.Proc != "" {
		opts = append(opts, model.WithEvidence("process", l.Proc))
	}
	// The remediation that fits every product on the list is a firewall
	// rule: binding to loopback is a different file and syntax for each.
	// It needs ufw or firewalld running, and it does nothing for a port
	// Docker publishes.
	kind := model.RemediationReview
	switch {
	case l.Proc == dockerProxy:
		kind = model.RemediationManual
		opts = append(opts, model.WithWhyNoFix("Docker publishes this port and accepts its traffic before the host firewall sees it; bind it to 127.0.0.1 in the Compose file instead (compose.ds018/ds019)."))
	case shield.Name == "":
		kind = model.RemediationManual
		opts = append(opts, model.WithWhyNoFix("Hostveil closes this with a ufw or firewalld rule, and neither is running here; enable a firewall first (firewall.inactive), or bind the service to 127.0.0.1 in its own config."))
	default:
		opts = append(opts, model.WithEvidence("firewall", shield.Name))
		if shield.Zone != "" {
			opts = append(opts, model.WithEvidence("zone", shield.Zone))
		}
	}
	return model.NewFinding(id, title, sev, model.SourcePorts, kind, opts...)
}

// listenerSubject identifies a listener for the finding's Service field:
// the process name qualified by port when known (unique across same-named
// processes on different ports), else just the port.
func listenerSubject(l platform.Listener) string {
	if l.Proc != "" {
		return fmt.Sprintf("%s:%d", l.Proc, l.Port)
	}
	return "port " + strconv.Itoa(l.Port)
}

func genericFinding(generic map[int]platform.Listener) model.Finding {
	ports := make([]int, 0, len(generic))
	for p := range generic {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	parts := make([]string, len(ports))
	for i, p := range ports {
		if proc := generic[p].Proc; proc != "" {
			parts[i] = fmt.Sprintf("%d (%s)", p, proc)
		} else {
			parts[i] = strconv.Itoa(p)
		}
	}
	list := strings.Join(parts, ", ")
	return model.NewFinding("ports.exposed", "Services exposed to the network with no firewall",
		model.SeverityLow, model.SourcePorts, model.RemediationManual,
		model.WithDescription("These services listen on a non-loopback address and no host firewall is active, so they are reachable from any network this host is on. Even if each is meant to be public, a firewall that denies inbound by default is your backstop when one is accidentally exposed."),
		model.WithHowToFix("Enable a host firewall that defaults to denying inbound traffic (allow SSH first), and bind any service that does not need to be public to 127.0.0.1. Exposed ports: "+list+"."),
		model.WithEvidence("ports", list),
	)
}

func portLabel(l platform.Listener) string {
	if l.Proc != "" {
		return fmt.Sprintf("%s (port %d)", l.Proc, l.Port)
	}
	return "port " + strconv.Itoa(l.Port)
}
