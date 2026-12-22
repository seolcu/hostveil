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
		return false, reason + "; the daemon's configuration cannot be read"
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
			"Docker API is encrypted but does not verify clients",
			model.SeverityHigh, model.SourceDockerd, model.RemediationReview,
			append(ev,
				model.WithDescription("The daemon serves its API over TLS but does not require a client certificate, so the traffic is confidential and the authorization is nonexistent. TLS without client verification authenticates the server to the client and nothing in the other direction: anyone who can reach the port still gets full control of the daemon, and full control of the daemon is root on this host."),
				model.WithHowToFix("Set `\"tlsverify\": true` alongside a `\"tlscacert\"` naming the CA that signed your client certificates, then restart the daemon. Docker treats `tlsverify` as the switch that turns encryption into authentication; without it the `tls` setting is only encryption."),
			)...,
		)}
	}

	desc := "The Docker daemon accepts API requests over TCP with no TLS client verification. The API has no authentication of its own, so anyone who can reach this port is root on this host: a single request can create a container with the host filesystem mounted inside it. This is not an escalation path that needs a vulnerability: it is the daemon working as documented, exposed to the network."
	if f.rootless() {
		desc = "The rootless Docker daemon accepts API requests over TCP with no TLS client verification. The API has no authentication of its own, so anyone who can reach this port gets full control of this user's containers and any file the user can read. Rootless keeps it from being immediate root on the host, which bounds the damage without making the port any harder to reach."
	}
	return []model.Finding{model.NewFinding(
		"dockerd.api-unauthenticated",
		"Docker API is exposed over TCP without authentication",
		model.SeverityHigh, model.SourceDockerd, model.RemediationReview,
		append(ev,
			model.WithDescription(desc),
			model.WithHowToFix("Remove the `tcp://` endpoint and administer the daemon over SSH instead (`DOCKER_HOST=ssh://user@host`), which is the supported remote path and needs no new listening port. If the socket must stay, put it behind mutual TLS: `\"tlsverify\": true` with `\"tlscacert\"`, `\"tlscert\"`, and `\"tlskey\"`, and restrict the port at the firewall as well."),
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
		"Docker socket is writable by every account on this host",
		model.SeverityHigh, model.SourceDockerd, model.RemediationReview,
		model.WithDescription("Every local account can connect to the Docker socket, and the Docker API grants whoever reaches it the ability to start a container with the host filesystem mounted inside. Any unprivileged user, and any process running as one (a web application, a compromised service account) can therefore become root on this host without a password and without an exploit."),
		model.WithHowToFix("Restore the socket to group-only access. The mode is set by systemd, so a `chmod` is undone at the next restart: put `[Socket]` / `SocketMode=0660` in a drop-in under /etc/systemd/system/docker.socket.d/, then `systemctl daemon-reload && systemctl restart docker.socket`. Grant access by adding accounts to the socket's group, and keep the mode at 0660."),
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
		extra = fmt.Sprintf(" Among them %s %s no interactive login, so %s a credential that can become root and that no one monitors.",
			plural(len(service), "is", "are"), joinNames(service),
			plural(len(service), "it is", "they are"))
	}

	return []model.Finding{model.NewFinding(
		"dockerd.group-members",
		fmt.Sprintf("%s can control the Docker daemon", plural(len(names), "One account", fmt.Sprintf("%d accounts", len(names)))),
		sev, model.SourceDockerd, model.RemediationReview,
		model.WithDescription(fmt.Sprintf("Membership in the %q group is root on this host. Anyone in it can start a container that mounts / and read or write any file, with no password prompt, no sudoers entry, and no entry in the sudo log. It is a privilege grant that looks like a convenience setting.%s", f.sock.group, extra)),
		model.WithHowToFix(fmt.Sprintf("Remove any account that does not need to administer containers: `gpasswd -d <user> %s`. For accounts that do, consider rootless Docker, which gives them a daemon of their own with no path to host root. Do not remove the account you are currently administering this host with until you have confirmed another route in.", f.sock.group)),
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
			"Containers can gain privileges through setuid binaries",
			model.SeverityMedium, model.SourceDockerd, model.RemediationReview,
			model.WithDescription("The daemon does not apply no-new-privileges by default, so a process inside a container can still gain privileges by executing a setuid binary. That is the step that turns a foothold in an application container into root inside that container, and root inside a container is the starting point for every escape technique that follows."),
			model.WithHowToFix("Add `\"no-new-privileges\": true` to /etc/docker/daemon.json and restart the daemon. It becomes the default for every container; a service that needs setuid escalation can still opt out with `security_opt: [\"no-new-privileges:false\"]`."),
			model.WithEvidence("security options", f.info.securityOptions()),
			model.WithMetadata("daemon_json", f.cfg.path),
		))
	}

	if !f.info.usernsRemap && !f.info.rootless {
		out = append(out, model.NewFinding(
			"dockerd.userns-remap",
			"Container root is host root",
			model.SeverityLow, model.SourceDockerd, model.RemediationReview,
			model.WithDescription("User-namespace remapping is not enabled, so uid 0 inside a container is uid 0 on the host. Any container escape, any bind mount the operator did not think through, and any misconfigured volume therefore lands with real root privileges. Remapping would map it to an unprivileged subordinate uid."),
			model.WithHowToFix("Set `\"userns-remap\": \"default\"` in /etc/docker/daemon.json and restart the daemon. Weigh it first: remapping changes the ownership of every bind mount, and containers using `--privileged`, host networking, or host PID cannot use it, which is why this is a Low and not an instruction."),
			model.WithEvidence("security options", f.info.securityOptions()),
			model.WithMetadata("daemon_json", f.cfg.path),
		))
	}

	// Docker does not support live restore in swarm mode.
	if !f.info.liveRestore && !f.info.swarmActive {
		out = append(out, model.NewFinding(
			"dockerd.live-restore",
			"Restarting the daemon stops every container",
			model.SeverityLow, model.SourceDockerd, model.RemediationAuto,
			model.WithDescription("Without live-restore, containers do not survive a daemon restart. The security cost is indirect and worth stating as such: it makes upgrading Docker an outage, so daemon updates get deferred, and a deferred daemon update is an unpatched daemon holding root on this host."),
			model.WithHowToFix("Add `\"live-restore\": true` to /etc/docker/daemon.json. Unlike the other daemon defaults this one is picked up by `systemctl reload docker`, so enabling it does not itself require an outage. It is unsupported in swarm mode."),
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
