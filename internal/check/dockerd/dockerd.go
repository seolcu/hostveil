// Package dockerd audits the Docker daemon's own configuration. Anyone who can
// use the daemon's API can become root on the host, so its sockets and the group
// that holds them matter most.
//
// Each rule reads one source:
//
//   - `docker info` reports the state the running daemon loaded. The default
//     hardening rules use it, because daemon.json may have been edited since the
//     last restart or be overridden by a flag.
//   - daemon.json and the unit's ExecStart are merged for the listening addresses
//     and TLS settings, which `docker info` does not report.
//   - `ss` only adds evidence. It cannot tell whether a socket requires TLS.
//
// The logging driver is not audited: `docker info` omits its options, and a compose
// file can override them, so a rule would fire on correctly configured hosts.
package dockerd

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// Checker reports weak Docker daemon configuration.
type Checker struct {
	// DaemonConfig is the daemon's JSON configuration file.
	DaemonConfig string
	// SocketPath is the unix socket the daemon listens on locally.
	SocketPath string
	// GroupPath and PasswdPath resolve the accounts in the socket's group.
	GroupPath  string
	PasswdPath string
	// Unit is the systemd service whose ExecStart may carry daemon flags.
	Unit string
}

// New returns a dockerd checker pointed at the real host paths.
func New() *Checker {
	return &Checker{
		DaemonConfig: "/etc/docker/daemon.json",
		SocketPath:   "/var/run/docker.sock",
		GroupPath:    "/etc/group",
		PasswdPath:   "/etc/passwd",
		Unit:         "docker.service",
	}
}

// Source identifies the dockerd domain.
func (*Checker) Source() model.Source { return model.SourceDockerd }

// Available requires a daemon that answers. A `docker` binary on PATH is not
// enough.
func (*Checker) Available(ctx context.Context, env platform.Env) (bool, string) {
	if ok, reason := platform.DockerReachable(ctx, env.Runner); !ok {
		return false, reason + "; Docker's configuration was not checked"
	}
	return true, ""
}

// Check gathers the configuration and runs the rules. Coverage is counted in
// rules, so losing one source keeps the findings from the others.
func (c *Checker) Check(ctx context.Context, env platform.Env) ([]model.Finding, error) {
	f := c.gather(ctx, env)

	var findings []model.Finding
	findings = append(findings, f.apiFindings()...)
	findings = append(findings, f.socketFindings()...)
	findings = append(findings, f.groupFindings()...)
	findings = append(findings, f.defaultsFindings()...)

	return findings, f.coverage().Err()
}

// facts is everything the checker learned. Each "known" flag separates "the
// answer is no" from "there was no answer".
type facts struct {
	cfg       config
	cfgKnown  bool
	cfgReason string

	info       info
	infoKnown  bool
	infoReason string

	sock       socket
	sockKnown  bool
	sockAbsent bool // no local socket: the daemon is reached over DOCKER_HOST
	sockReason string

	members       []member
	membersKnown  bool
	membersReason string

	// listeners only adds evidence.
	listeners []platform.Listener
}

// gather reads every source and records why any of them could not be read.
func (c *Checker) gather(ctx context.Context, env platform.Env) *facts {
	f := &facts{}

	f.cfg, f.cfgKnown, f.cfgReason = c.readConfig(ctx, env)
	f.info, f.infoKnown, f.infoReason = readInfo(ctx, env.Runner)
	f.sock, f.sockKnown, f.sockAbsent, f.sockReason = c.readSocket()

	// The group is whichever one owns the socket, so the socket comes first.
	if f.sockKnown {
		f.members, f.membersKnown, f.membersReason = c.readMembers(f.sock.gid)
	}

	// A failing `ss` is not partial coverage, because it only adds evidence.
	f.listeners, _ = platform.Listeners(ctx, env.Runner)

	return f
}

// rootless reports whether this is a rootless daemon.
func (f *facts) rootless() bool { return f.infoKnown && f.info.rootless }

// coverage counts the rules that ran and the rules each missing source cost.
func (f *facts) coverage() *check.Coverage {
	cov := &check.Coverage{}

	// The two socket-configuration rules.
	if f.cfgKnown {
		cov.Covered(2)
	} else {
		cov.Missed(2, f.cfgReason)
	}

	// The three daemon-default rules.
	if f.infoKnown {
		cov.Covered(3)
	} else {
		cov.Missed(3, f.infoReason)
	}

	// Without a local socket the mode rule does not apply.
	if !f.sockAbsent {
		if f.sockKnown {
			cov.Covered(1)
		} else {
			cov.Missed(1, f.sockReason)
		}
	}

	// A rootless daemon's socket gives access only to that user's containers.
	if !f.sockAbsent && !f.rootless() {
		switch {
		case f.membersKnown:
			cov.Covered(1)
		case f.sockKnown:
			cov.Missed(1, f.membersReason)
		default:
			// The socket's own entry already states the reason.
			cov.Missed(1, "")
		}
	}
	return cov
}

// apiFindings judges the daemon's network-facing sockets. TLS with client
// verification is clean. TLS without it and plain TCP are both High, but have
// separate findings because the remediations differ.
func (f *facts) apiFindings() []model.Finding {
	if !f.cfgKnown {
		return nil
	}
	exposed := f.cfg.exposedEndpoints()
	if len(exposed) == 0 {
		return nil
	}
	if f.cfg.tlsVerify {
		return nil
	}

	ev := []model.FindingOption{
		model.WithEvidence("endpoints", strings.Join(exposed, model.EvidenceSeparator)),
		model.WithEvidence("configured in", f.cfg.origin()),
		model.WithMetadata("daemon_json", f.cfg.path),
		model.WithMetadata("unit", f.cfg.unit),
		model.WithMetadata("file_endpoints", strings.Join(intersect(exposed, f.cfg.fileHosts), model.EvidenceSeparator)),
		model.WithMetadata("unit_endpoints", strings.Join(intersect(exposed, f.cfg.unitHosts), model.EvidenceSeparator)),
		model.WithMetadata("file_hosts", strings.Join(f.cfg.fileHosts, model.EvidenceSeparator)),
	}
	// With several ExecStart lines, which one to rewrite is not known.
	if len(f.cfg.unitArgv) == 1 {
		ev = append(ev, model.WithMetadata("execstart", f.cfg.unitArgv[0]))
	}
	if obs := f.observed(exposed); obs != "" {
		ev = append(ev, model.WithEvidence("listening", obs))
	}

	if f.cfg.tls {
		return []model.Finding{model.NewFinding(
			"dockerd.api-tls-unverified",
			"Docker API does not check who connects",
			model.SeverityHigh, model.SourceDockerd, model.RemediationReview,
			append(ev,
				model.WithDescription("The Docker API is open to the network with TLS, but Docker "+
					"does not ask clients for a certificate. The traffic is encrypted, but anyone "+
					"who can reach the port controls Docker, which is the same as root on this host."),
				model.WithHowToFix("Set `\"tlsverify\": true`, and set `\"tlscacert\"` to the CA that "+
					"signed your client certificates. Then restart Docker."),
			)...,
		)}
	}

	desc := "The Docker API is open to the network and asks for no password or certificate. Anyone " +
		"who can reach this port can start a container with this host's disk mounted, which is the " +
		"same as root on this host."
	if f.rootless() {
		desc = "The API of this rootless Docker is open to the network and asks for no password or " +
			"certificate. Anyone who can reach this port controls the user's containers and can read " +
			"every file the user can read. They do not become root on this host directly."
	}
	return []model.Finding{model.NewFinding(
		"dockerd.api-unauthenticated",
		"Docker API is open to the network without a login",
		model.SeverityHigh, model.SourceDockerd, model.RemediationReview,
		append(ev,
			model.WithDescription(desc),
			model.WithHowToFix("Remove the `tcp://` address and manage Docker over SSH "+
				"(`DOCKER_HOST=ssh://user@host`), which needs no open port. If you need the port, "+
				"require client certificates (`\"tlsverify\": true` with `\"tlscacert\"`, `\"tlscert\"` "+
				"and `\"tlskey\"`) and limit it in the firewall as well."),
		)...,
	)}
}

// observed renders the endpoints `ss` confirms are listening. It is evidence only.
func (f *facts) observed(exposed []string) string {
	want := map[int]bool{}
	for _, e := range exposed {
		if _, port, ok := splitEndpoint(e); ok {
			want[port] = true
		}
	}
	var seen []string
	for _, l := range f.listeners {
		if want[l.Port] && !l.Loopback() {
			seen = append(seen, fmt.Sprintf("%s:%d", l.Addr, l.Port))
		}
	}
	sort.Strings(seen)
	return strings.Join(seen, model.EvidenceSeparator)
}

// socketFindings judges the local unix socket's permissions. Connecting requires
// write permission, so only the world-write bit matters.
func (f *facts) socketFindings() []model.Finding {
	if !f.sockKnown || f.sock.perm&0o002 == 0 {
		return nil
	}
	return []model.Finding{model.NewFinding(
		"dockerd.socket-world-writable",
		"Every account on this host can use the Docker socket",
		model.SeverityHigh, model.SourceDockerd, model.RemediationReview,
		model.WithDescription("Any account or service on this host can use Docker to start a "+
			"container with the host's disk mounted. That makes it root without a password."),
		model.WithHowToFix("Set `SocketMode=0660` under `[Socket]` in a file in "+
			"/etc/systemd/system/docker.socket.d/, then run `systemctl daemon-reload && systemctl "+
			"restart docker.socket`. A `chmod` alone is undone at the next restart. Add accounts "+
			"that need Docker to the socket's group."),
		model.WithEvidence("path", f.sock.path),
		model.WithEvidence("mode", fmt.Sprintf("%04o", f.sock.perm)),
	)}
}

// groupFindings reports the accounts in the socket's group, which gives them root
// on this host. It is in this domain because the group is whichever one owns the
// socket, and because without Docker the membership grants nothing.
func (f *facts) groupFindings() []model.Finding {
	if !f.membersKnown || len(f.members) == 0 || f.rootless() {
		return nil
	}

	var names, service []string
	for _, m := range f.members {
		names = append(names, m.name)
		if m.system {
			service = append(service, m.name)
		}
	}

	// An administrator in this group is common and gets Medium. A service account
	// with no login is High, because nobody monitors that credential.
	sev, extra := model.SeverityMedium, ""
	if len(service) > 0 {
		sev = model.SeverityHigh
		extra = fmt.Sprintf(" %s %s for a service. An attacker who takes over that service can become root through the account.",
			joinNames(service), plural(len(service), "is an account", "are accounts"))
	}

	return []model.Finding{model.NewFinding(
		"dockerd.group-members",
		fmt.Sprintf("%s can control Docker", plural(len(names), "One account", fmt.Sprintf("%d accounts", len(names)))),
		sev, model.SourceDockerd, model.RemediationReview,
		model.WithDescription(fmt.Sprintf("Anyone in the %q group can become root on this host. They "+
			"can start a container that mounts the whole disk, without a password and without a "+
			"trace in the sudo log.%s", f.sock.group, extra)),
		model.WithHowToFix(fmt.Sprintf("Remove each account that does not need to manage containers: "+
			"`gpasswd -d <user> %s`. For the others, consider rootless Docker, which does not give "+
			"root on the host. Do not remove the account you are using now until you have another "+
			"way in.", f.sock.group)),
		model.WithEvidence("group", f.sock.group),
		model.WithEvidence("members", strings.Join(names, model.EvidenceSeparator)),
	)}
}

// defaultsFindings covers the daemon-wide container defaults, read from
// `docker info`.
func (f *facts) defaultsFindings() []model.Finding {
	if !f.infoKnown {
		return nil
	}
	var out []model.Finding

	if !f.info.noNewPrivileges {
		out = append(out, model.NewFinding(
			"dockerd.no-new-privileges",
			"Containers do not get no-new-privileges by default",
			model.SeverityMedium, model.SourceDockerd, model.RemediationReview,
			model.WithDescription("A program in a container can gain root inside it through a setuid "+
				"file, which runs with its owner's rights. As root, an attacker has more ways to "+
				"break out of the container."),
			model.WithHowToFix("Add `\"no-new-privileges\": true` to /etc/docker/daemon.json and "+
				"restart Docker. If a service needs setuid files, turn the setting off for it with "+
				"`security_opt: [\"no-new-privileges:false\"]`."),
			model.WithEvidence("security options", f.info.securityOptions()),
			model.WithMetadata("daemon_json", f.cfg.path),
		))
	}

	if !f.info.usernsRemap && !f.info.rootless {
		out = append(out, model.NewFinding(
			"dockerd.userns-remap",
			"Root in a container is root on the host",
			model.SeverityLow, model.SourceDockerd, model.RemediationReview,
			model.WithDescription("User-namespace remapping is off, so root in a container has the "+
				"same user ID as root on the host. An attacker who breaks out of a container is root "+
				"here, and a container can change mounted host files as root."),
			model.WithHowToFix("Set `\"userns-remap\": \"default\"` in /etc/docker/daemon.json and "+
				"restart Docker. Check first what it affects. Containers can no longer write to "+
				"mounted files that belong to root, and containers with `--privileged`, host "+
				"networking or the host's PID namespace do not run unless they opt out."),
			model.WithEvidence("security options", f.info.securityOptions()),
			model.WithMetadata("daemon_json", f.cfg.path),
		))
	}

	// Docker does not support live restore in swarm mode.
	if !f.info.liveRestore && !f.info.swarmActive {
		out = append(out, model.NewFinding(
			"dockerd.live-restore",
			"Restarting Docker stops every container",
			model.SeverityLow, model.SourceDockerd, model.RemediationAuto,
			model.WithDescription("live-restore is off, so your containers stop whenever Docker "+
				"restarts, for example during an update. That makes it tempting to put off Docker's "+
				"security updates."),
			model.WithHowToFix("Add `\"live-restore\": true` to /etc/docker/daemon.json and run "+
				"`systemctl reload docker`, which stops no container. It is not supported in swarm "+
				"mode."),
			model.WithEvidence("live restore", "disabled"),
			model.WithMetadata("daemon_json", f.cfg.path),
		))
	}
	return out
}

// plural picks between a singular and a plural form.
func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// joinNames renders a list of accounts as English prose.
func joinNames(names []string) string {
	switch len(names) {
	case 1:
		return names[0]
	case 2:
		return names[0] + " and " + names[1]
	default:
		return strings.Join(names[:len(names)-1], ", ") + ", and " + names[len(names)-1]
	}
}

// intersect is the members of a that are also in b, in a's order.
func intersect(a, b []string) []string {
	var out []string
	for _, x := range a {
		if slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}
