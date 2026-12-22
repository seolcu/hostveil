package firewall

import (
	"context"
	"os"
	"strings"

	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// inboundPolicy is what the active front-end does with a packet no rule matched.
type inboundPolicy int

const (
	// policyUnknown means the front-end could not be queried, usually for lack
	// of root.
	policyUnknown inboundPolicy = iota
	policyDeny
	policyAllow // accepted
)

// defaultInbound reports the default inbound policy of which, the front-end Probe
// reported active. nftables and iptables need no query: Probe calls them active
// only after seeing a drop or reject policy.
func defaultInbound(ctx context.Context, r platform.CommandRunner, which string) inboundPolicy {
	switch which {
	case "ufw":
		out, err := r.Run(ctx, "ufw", "status", "verbose")
		if err != nil {
			return policyUnknown
		}
		return parseUFWDefault(string(out))
	case "firewalld":
		zone, err := r.Run(ctx, "firewall-cmd", "--get-default-zone")
		if err != nil {
			return policyUnknown
		}
		name := strings.TrimSpace(string(zone))
		if name == "" {
			return policyUnknown
		}
		out, err := r.Run(ctx, "firewall-cmd", "--zone="+name, "--list-all")
		if err != nil {
			return policyUnknown
		}
		return parseFirewalldTarget(string(out))
	case "pve-firewall":
		b, err := platform.ReadFileBounded(pveClusterFirewall, 1<<20)
		switch {
		case os.IsNotExist(err):
			// Without cluster.fw, policy_in has its default, DROP.
			return policyDeny
		case err != nil:
			return policyUnknown
		}
		return parsePVEPolicyIn(string(b))
	default:
		return policyDeny
	}
}

// pveClusterFirewall is the datacenter firewall configuration. A var for tests.
var pveClusterFirewall = "/etc/pve/firewall/cluster.fw"

// parsePVEPolicyIn reads policy_in from cluster.fw's [OPTIONS] section. The
// default is DROP.
func parsePVEPolicyIn(body string) inboundPolicy {
	section := ""
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToUpper(strings.Trim(line, "[]"))
			continue
		}
		if section != "OPTIONS" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(k) != "policy_in" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(v), "ACCEPT") {
			return policyAllow
		}
		return policyDeny
	}
	return policyDeny
}

// parseUFWDefault reads the incoming half of ufw's default line:
//
//	Default: deny (incoming), allow (outgoing), disabled (routed)
func parseUFWDefault(out string) inboundPolicy {
	for _, line := range strings.Split(strings.ToLower(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "default:") {
			continue
		}
		for _, part := range strings.Split(strings.TrimPrefix(line, "default:"), ",") {
			if !strings.Contains(part, "(incoming)") {
				continue
			}
			switch {
			case strings.Contains(part, "deny"), strings.Contains(part, "reject"):
				return policyDeny
			case strings.Contains(part, "allow"):
				return policyAllow
			}
		}
	}
	// Every ufw version with `status verbose` prints the line, so without it the
	// output is not understood.
	return policyUnknown
}

// parseFirewalldTarget reads the zone target from `firewall-cmd --list-all`. Only
// ACCEPT permits unmatched inbound traffic; "default" means reject.
func parseFirewalldTarget(out string) inboundPolicy {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "target:") {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(line, "target:")), "ACCEPT") {
			return policyAllow
		}
		return policyDeny
	}
	return policyUnknown
}

// defaultAllowFinding reports a firewall that runs and permits. It has the same
// level and the same fix constraints as firewall.inactive: the SSH port must be
// known, and the change cannot be rolled back, so it is Review.
func defaultAllowFinding(which string) model.Finding {
	how := "Run `ufw default deny incoming`, then `ufw reload`. Make sure your SSH port is allowed first (`ufw allow OpenSSH`): the deny policy takes effect immediately and an unallowed session is the one you are using."
	if which == "pve-firewall" {
		how = "Set `policy_in: DROP` under [OPTIONS] in /etc/pve/firewall/cluster.fw (Datacenter → Firewall → Options → Input Policy), after adding rules for anything that must stay reachable; the management network keeps the web interface and SSH through the built-in management IP set."
	}
	if which == "firewalld" {
		how = "Set the default zone's target to something other than ACCEPT (`firewall-cmd --permanent --zone=<zone> --set-target=default`, then `firewall-cmd --reload`). Make sure the ssh service is allowed in that zone first: the new target takes effect immediately."
	}
	return model.NewFinding("firewall.default-allow",
		"Firewall is running but accepts everything by default",
		model.SeverityHigh, model.SourceFirewall, model.RemediationReview,
		model.WithDescription("A firewall is active, but its default policy for inbound traffic is to accept. Every port a service binds to a non-loopback address is reachable from any network this host is on, exactly as if no firewall were running: the difference is that `"+which+"` reports it as active, so the host looks protected. A firewall is only a backstop if what it does with traffic no rule matched is refuse it."),
		model.WithHowToFix(how),
		model.WithEvidence("firewall", which),
		model.WithEvidence("default_inbound", "allow"),
	)
}
