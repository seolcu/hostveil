// Package firewall checks whether a host firewall is active, what it does with
// unmatched inbound traffic, and whether Docker's published ports bypass it.
package firewall

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// Checker reports whether the host has an active firewall.
type Checker struct {
	// DaemonConfigPath is Docker's daemon.json; empty means the default path.
	DaemonConfigPath string
	// InContainer reports whether this scan runs inside a container; nil means
	// platform.ContainerRuntime.
	InContainer func() (bool, string)
}

// New returns a firewall checker.
func New() *Checker { return &Checker{} }

func (c *Checker) containerGate() (bool, string) {
	if c.InContainer != nil {
		return c.InContainer()
	}
	return platform.ContainerRuntime()
}

func (c *Checker) daemonConfig() string {
	if c.DaemonConfigPath != "" {
		return c.DaemonConfigPath
	}
	return defaultDaemonConfig
}

// Source identifies the firewall domain.
func (*Checker) Source() model.Source { return model.SourceFirewall }

// Available requires a Linux host that is not a container. On macOS and inside a
// container none of the probed tools exist, and reporting that as "no firewall"
// would be a false HIGH finding: macOS uses pf, and a container's ports are
// filtered by its host.
func (c *Checker) Available(_ context.Context, _ platform.Env) (bool, string) {
	if ok, why := platform.AuditableOS(); !ok {
		return false, why
	}
	if in, why := c.containerGate(); in {
		return false, why + "; the host's firewall protects a container and cannot be checked from " +
			"inside it"
	}
	return true, ""
}

// Check probes the known firewall front-ends. A tool that is installed but could
// not be queried, usually for lack of root, makes the domain partial and is never
// reported as a missing firewall.
func (c *Checker) Check(ctx context.Context, env platform.Env) ([]model.Finding, error) {
	switch status, which := Probe(ctx, env.Runner); status {
	case StatusActive:
		var findings []model.Finding
		var cov check.Coverage

		switch defaultInbound(ctx, env.Runner, which) {
		case policyAllow:
			f := defaultAllowFinding(which)
			if which == "firewalld" {
				// The zone whose target the fix changes.
				if zone, err := env.Runner.Run(ctx, "firewall-cmd", "--get-default-zone"); err == nil {
					f.Evidence["zone"] = strings.TrimSpace(string(zone))
				}
			}
			findings = append(findings, withSSHPortEvidence(f, ctx, env.Runner))
		case policyUnknown:
			cov.Missed(0, "cannot read "+which+"'s default policy for incoming traffic, so it "+
				"was not checked; re-run with sudo")
		}

		// Published container ports are accepted before the firewall's rules.
		if which == "ufw" || which == "firewalld" {
			fs, err := checkDockerBypass(ctx, env.Runner, c.daemonConfig(), which)
			findings = append(findings, fs...)
			var pe *check.PartialError
			switch {
			case errors.As(err, &pe):
				cov.Missed(0, pe.Reason)
			case err != nil:
				return findings, err
			}
		}
		return findings, cov.Err()
	case StatusUnknown:
		return nil, &check.PartialError{
			Reason: "cannot read the firewall's state; re-run with sudo",
		}
	}
	how := "Allow your SSH port first, or you may lock yourself out. Then turn on a firewall that " +
		"denies incoming traffic by default, and allow only the ports you need."
	if platform.Has(env.Runner, "pve-firewall") {
		// ufw or firewalld would conflict with Proxmox's own firewall over the
		// same chains.
		how = "Turn on Proxmox VE's own firewall and do not install another one. In the web " +
			"interface, go to Datacenter > Firewall > Options > Firewall, or set `enable: 1` under " +
			"[OPTIONS] in /etc/pve/firewall/cluster.fw. It denies incoming traffic by default, " +
			"except for the web interface (8006) and SSH from the management network. Check first " +
			"that you connect from an address in that network."
	}
	findings := []model.Finding{
		model.NewFinding("firewall.inactive", "No firewall is on",
			model.SeverityHigh, model.SourceFirewall, model.RemediationReview,
			model.WithDescription("Without a firewall, every service that listens on all interfaces "+
				"is open to every network this host is connected to. A firewall also protects a "+
				"service that you open by mistake."),
			model.WithHowToFix(how),
			model.WithEvidence("available", strings.Join(availableTools(env.Runner), ", ")),
		),
	}
	// Without the SSH port there is no fix, because enabling a default-deny policy
	// could lock the operator out with no rollback.
	findings[0] = withSSHPortEvidence(findings[0], ctx, env.Runner)
	return findings, nil
}

// withSSHPortEvidence attaches the ports sshd listens on. The fixes for
// firewall.inactive and firewall.default-allow need them to keep SSH open.
func withSSHPortEvidence(f model.Finding, ctx context.Context, r platform.CommandRunner) model.Finding {
	ports, ok := sshPorts(ctx, r)
	if !ok {
		return f
	}
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, strconv.Itoa(p))
	}
	f.Evidence["ssh_port"] = strings.Join(parts, ",")
	return f
}

// sshPorts finds every port sshd accepts logins on from the network, sorted and
// deduplicated. All of them matter: an operator changing the SSH port runs two at
// once, and the fix must not cut off the one in use. The kernel's socket table is
// read because the config may differ from the running daemon.
//
// A login session also listens, for X11 and `ssh -R` forwards. Those are on
// loopback unless GatewayPorts is on, and since OpenSSH 9.8 the process is named
// sshd-session. An older sshd with GatewayPorts on cannot be told apart here.
func sshPorts(ctx context.Context, r platform.CommandRunner) ([]int, bool) {
	ls, err := platform.Listeners(ctx, r)
	if err != nil {
		return nil, false
	}
	seen := map[int]bool{}
	var ports []int
	for _, l := range ls {
		if l.Loopback() || strings.HasPrefix(l.Proc, "sshd-session") {
			continue
		}
		if strings.Contains(l.Proc, "sshd") && !seen[l.Port] {
			seen[l.Port] = true
			ports = append(ports, l.Port)
		}
	}
	sort.Ints(ports)
	return ports, len(ports) > 0
}

// Status is the outcome of probing the host's firewall front-ends.
type Status int

const (
	StatusInactive Status = iota
	StatusActive
	// StatusUnknown means a firewall tool is installed but could not be
	// queried, which usually means missing root.
	StatusUnknown
)

// Probe reports whether any supported host firewall is actively filtering, and
// which one.
func Probe(ctx context.Context, r platform.CommandRunner) (Status, string) {
	unreadable := false

	query := func(tool, which string, args []string, active func(string) bool) (Status, string) {
		if !platform.Has(r, tool) {
			return StatusInactive, ""
		}
		out, err := r.Run(ctx, tool, args...)
		if err != nil {
			unreadable = true
			return StatusInactive, ""
		}
		if active(string(out)) {
			return StatusActive, which
		}
		return StatusInactive, ""
	}

	if st, which := query("ufw", "ufw", []string{"status"}, func(s string) bool {
		return strings.Contains(strings.ToLower(s), "status: active")
	}); st == StatusActive {
		return st, which
	}
	// firewall-cmd's exit status is read because some versions print "running" to
	// stderr, which Run does not capture. 252 means firewalld is not running; any
	// other failure, such as 253 for an unauthorized user, is no answer.
	if platform.Has(r, "firewall-cmd") {
		_, err := r.Run(ctx, "firewall-cmd", "--state")
		code, coded := platform.ExitCode(err)
		switch {
		case err == nil:
			return StatusActive, "firewalld"
		case coded && code == firewalldNotRunning:
		default:
			unreadable = true
		}
	}
	// Proxmox VE filters through PVEFW-* chains under an INPUT policy of ACCEPT,
	// which the nft and iptables probes would read as no firewall. The status line
	// may end in " (pending changes)".
	if st, which := query("pve-firewall", "pve-firewall", []string{"status"}, func(s string) bool {
		for _, line := range strings.Split(strings.ToLower(s), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "status: enabled/running") {
				return true
			}
		}
		return false
	}); st == StatusActive {
		return st, which
	}
	if st, which := query("nft", "nftables", []string{"list", "ruleset"}, hasHostFirewall); st == StatusActive {
		return st, which
	}
	// A host on iptables-persistent may have no nft binary.
	if st, which := query("iptables", "iptables", []string{"-S", "INPUT"}, hasDropPolicy); st == StatusActive {
		return st, which
	}

	if unreadable {
		return StatusUnknown, ""
	}
	return StatusInactive, ""
}

// hasHostFirewall reports whether an nft ruleset has a base chain hooked at input
// that refuses what its rules do not accept, by its policy or by a last rule that
// matches everything. Docker's tables never have one, so they do not count as a
// host firewall.
func hasHostFirewall(out string) bool {
	lower := strings.ToLower(out)
	inChain, accepted, ipv4 := false, false, false
	for _, line := range strings.Split(lower, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "table ") {
			ipv4 = strings.HasPrefix(line, "table ip ") || strings.HasPrefix(line, "table inet ")
		}
		if strings.HasPrefix(line, "chain ") || line == "}" {
			inChain = false
		}
		if strings.Contains(line, "hook input") {
			inChain, accepted = true, false
		}
		if !inChain {
			continue
		}
		if strings.Contains(line, "policy drop") || strings.Contains(line, "policy reject") {
			return true
		}
		switch nftCatchAll(line) {
		case "accept", "return", "goto":
			accepted = true
		case "drop", "reject":
			// A last rule in an ip6 or bridge table leaves IPv4 open.
			if !accepted && ipv4 {
				return true
			}
		}
	}
	return false
}

// nftCatchAll returns the verdict of a rule with no match expression, and "" for
// any other line. A counter may come before the verdict and reject options after it.
// No later rule in the chain is reached after a return or a goto either.
func nftCatchAll(line string) string {
	line, _, _ = strings.Cut(line, " comment ")
	f := strings.Fields(line)
	if len(f) > 0 && f[0] == "counter" {
		f = f[1:]
		if len(f) >= 4 && f[0] == "packets" && f[2] == "bytes" {
			f = f[4:]
		}
	}
	if len(f) == 0 || (f[0] != "reject" && f[0] != "goto" && len(f) > 1) {
		return ""
	}
	switch f[0] {
	case "accept", "drop", "reject", "return", "goto":
		return f[0]
	}
	return ""
}

// hasDropPolicy reports whether `iptables -S INPUT` refuses traffic that no rule
// accepts, by the chain's policy or by a rule that matches everything. Oracle
// Cloud images and RHEL's iptables-services keep the ACCEPT policy and end the
// chain with such a REJECT.
func hasDropPolicy(out string) bool {
	accepted := false
	for _, line := range strings.Split(strings.ToLower(out), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "-p input drop", line == "-p input reject":
			return true
		case line == "-a input -j accept", line == "-a input -j return",
			strings.HasPrefix(line, "-a input -g "):
			accepted = true
		case line == "-a input -j drop", line == "-a input -j reject",
			strings.HasPrefix(line, "-a input -j reject --reject-with "):
			if !accepted {
				return true
			}
		}
	}
	return false
}

// ProbedTools names every binary Probe consults. Tests in other packages use it to
// build a host with no firewall.
var ProbedTools = []string{"ufw", "firewall-cmd", "pve-firewall", "nft", "iptables"}

func availableTools(r platform.CommandRunner) []string {
	var tools []string
	for _, t := range ProbedTools {
		if platform.Has(r, t) {
			tools = append(tools, t)
		}
	}
	if len(tools) == 0 {
		return []string{"none installed"}
	}
	return tools
}

// firewalldNotRunning is firewall-cmd's exit status NOT_RUNNING.
const firewalldNotRunning = 252
