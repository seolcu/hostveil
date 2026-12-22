package fix

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/seolcu/hostveil/internal/model"
)

// registerFirewall wires the fixes that turn a default-deny policy on. The
// checker reads sshd's ports from the kernel's socket table, and every fix
// allows those ports before the policy, because nothing can roll a lockout back.
func registerFirewall(r *Registry) {
	r.Register("firewall.inactive", buildEnableFirewall)
	r.Register("firewall.default-allow", buildFixDefaultAllow)
}

func buildEnableFirewall(f model.Finding) (Fix, error) {
	// No port, no fix: guessing 22 could lock the operator out. All ports are
	// allowed, because an operator moving SSH to a new port has two open.
	ports, err := parseSSHPorts(f.Evidence["ssh_port"])
	if err != nil {
		return Fix{}, fmt.Errorf("finding %s does not name the port(s) sshd is listening on, "+
			"so enabling a firewall could lock the operator out: %w", f.ID, err)
	}
	if !strings.Contains(f.Evidence["available"], "ufw") {
		if strings.Contains(f.Evidence["available"], "firewall-cmd") &&
			!strings.Contains(f.Evidence["available"], "pve-firewall") {
			return enableFirewalld(f, ports), nil
		}
		return Fix{}, fmt.Errorf("finding %s reports neither ufw nor firewalld, and nftables "+
			"and iptables take rules this fix cannot write safely", f.ID)
	}
	// Proxmox VE's own firewall manages the same chains. A default-deny INPUT
	// from ufw would drop the web interface on 8006 and the cluster's corosync
	// and migration traffic.
	if strings.Contains(f.Evidence["available"], "pve-firewall") {
		return Fix{}, fmt.Errorf("finding %s is on a Proxmox VE host, where the datacenter "+
			"firewall is the one to enable; leave ufw off", f.ID)
	}
	spelled := joinPorts(ports)
	commands := append(ufwAllow(ports), []string{"ufw", "--force", "enable"})

	return Fix{
		FindingID: f.ID,
		Label:     "Enable ufw, allowing SSH on port " + spelled + " first",
		// One ordered procedure; EffectiveKind floors it to Review as exec.
		Kind: model.RemediationAuto,
		Actions: []Action{{
			Label: "Allow SSH on " + spelled + "/tcp, then enable ufw with a default-deny inbound policy",
			Benefit: "Turns on default-deny, so only the ports Hostveil confirmed sshd is " +
				"listening on stay reachable; everything else stops accepting connections from off this host.",
			Warning: "Every inbound port except " + spelled + "/tcp stops being reachable the moment this " +
				"runs, including anything a container publishes. There is no rollback checkpoint: " +
				"exec fixes are not file-backed, so undoing it means `ufw disable` by hand.",
			Kind:     ActionExec,
			Commands: commands,
		}},
	}, nil
}

// buildFixDefaultAllow flips a running firewall's default inbound policy from
// allow to deny, allowing SSH first.
func buildFixDefaultAllow(f model.Finding) (Fix, error) {
	ports, err := parseSSHPorts(f.Evidence["ssh_port"])
	if err != nil {
		return Fix{}, fmt.Errorf("finding %s does not name the port(s) sshd is listening on, "+
			"so tightening the firewall's default policy could lock the operator out: %w", f.ID, err)
	}
	switch f.Evidence["firewall"] {
	case "ufw":
	case "firewalld":
		if f.Evidence["zone"] == "" {
			return Fix{}, fmt.Errorf("finding %s does not name firewalld's default zone; re-scan before fixing", f.ID)
		}
		return firewalldDenyByDefault(f, ports), nil
	default:
		return Fix{}, fmt.Errorf("finding %s reports %q, and only ufw's and firewalld's default "+
			"policy have a registered fix", f.ID, f.Evidence["firewall"])
	}
	spelled := joinPorts(ports)
	commands := append(ufwAllow(ports), []string{"ufw", "default", "deny", "incoming"}, []string{"ufw", "reload"})

	return Fix{
		FindingID: f.ID,
		Label:     "Allow SSH on port " + spelled + ", then deny inbound traffic by default",
		Kind:      model.RemediationAuto,
		Actions: []Action{{
			Label: "Allow SSH on " + spelled + "/tcp, then set ufw's default inbound policy to deny",
			Benefit: "Flips a firewall that is already running from allow-by-default to deny-by-default, " +
				"closing every port nothing has explicitly opened on a host where a firewall was already " +
				"assumed to be doing that job.",
			Warning: "Every inbound port except " + spelled + "/tcp stops being reachable the moment this " +
				"runs, including anything a container publishes. There is no rollback checkpoint: " +
				"exec fixes are not file-backed, so undoing it means `ufw default allow incoming` by hand.",
			Kind:     ActionExec,
			Commands: commands,
		}},
	}, nil
}

// parseSSHPorts reads the comma-separated list of ports sshd listens on. One
// unparseable entry fails the whole list, because allowing only the rest before a
// default-deny policy could sever the operator.
func parseSSHPorts(raw string) ([]int, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("no port recorded")
	}
	var out []int
	for _, field := range strings.Split(raw, ",") {
		port, err := strconv.Atoi(strings.TrimSpace(field))
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("%q is not a port", field)
		}
		out = append(out, port)
	}
	return out, nil
}

// enableFirewalld starts a firewalld that is installed and stopped.
// firewall-offline-cmd writes the permanent configuration without the daemon,
// so the SSH allow is in place before the policy is.
func enableFirewalld(f model.Finding, ports []int) Fix {
	spelled := joinPorts(ports)
	var cmds [][]string
	for _, p := range ports {
		cmds = append(cmds, []string{"firewall-offline-cmd", "--add-port=" + strconv.Itoa(p) + "/tcp"})
	}
	cmds = append(cmds,
		[]string{"firewall-offline-cmd", "--set-target=default"},
		[]string{"systemctl", "enable", "--now", "firewalld"})
	return Fix{
		FindingID: f.ID,
		Label:     "Start firewalld, allowing SSH on port " + spelled + " first",
		Kind:      model.RemediationAuto,
		Actions: []Action{{
			Label: "Allow SSH on " + spelled + "/tcp in firewalld's default zone, set it to reject by default, " +
				"then enable and start firewalld",
			Benefit: "Turns on default-deny, so only the ports Hostveil confirmed sshd is " +
				"listening on (and the services the default zone already allows) stay reachable.",
			Warning: "Every inbound port the default zone does not already allow, except " + spelled +
				"/tcp, stops being reachable the moment firewalld starts. Ports Docker publishes stay " +
				"reachable: Docker's rules come first. There is no rollback checkpoint: undo it with " +
				"`systemctl disable --now firewalld`.",
			Kind:     ActionExec,
			Commands: cmds,
		}},
	}
}

// firewalldDenyByDefault is buildFixDefaultAllow for firewalld. SSH is allowed
// at runtime and permanently first. A zone target is permanent-only, so the
// reload is what puts it in force.
func firewalldDenyByDefault(f model.Finding, ports []int) Fix {
	zone := f.Evidence["zone"]
	spelled := joinPorts(ports)
	var cmds [][]string
	for _, p := range ports {
		port := "--add-port=" + strconv.Itoa(p) + "/tcp"
		cmds = append(cmds,
			[]string{"firewall-cmd", "--zone=" + zone, port},
			[]string{"firewall-cmd", "--permanent", "--zone=" + zone, port})
	}
	cmds = append(cmds,
		[]string{"firewall-cmd", "--permanent", "--zone=" + zone, "--set-target=default"},
		[]string{"firewall-cmd", "--reload"})
	return Fix{
		FindingID: f.ID,
		Label:     "Allow SSH on port " + spelled + ", then make firewalld's " + zone + " zone reject by default",
		Kind:      model.RemediationAuto,
		Actions: []Action{{
			Label: "Allow SSH on " + spelled + "/tcp in " + zone + ", set its target to default, and reload firewalld",
			Benefit: "Flips a firewall that is already running from accept-by-default to reject-by-default, " +
				"closing every port nothing has explicitly opened.",
			Warning: "Every inbound port the " + zone + " zone does not allow, except " + spelled + "/tcp, stops " +
				"being reachable. The reload also drops any rule that was added without --permanent. There is " +
				"no rollback checkpoint: undo it with `firewall-cmd --permanent --zone=" + zone +
				" --set-target=ACCEPT && firewall-cmd --reload`.",
			Kind:     ActionExec,
			Commands: cmds,
		}},
	}
}

func ufwAllow(ports []int) [][]string {
	cmds := make([][]string, 0, len(ports)+2)
	for _, p := range ports {
		cmds = append(cmds, []string{"ufw", "allow", strconv.Itoa(p) + "/tcp"})
	}
	return cmds
}

func joinPorts(ports []int) string {
	list := make([]string, 0, len(ports))
	for _, p := range ports {
		list = append(list, strconv.Itoa(p))
	}
	return strings.Join(list, " and ")
}
