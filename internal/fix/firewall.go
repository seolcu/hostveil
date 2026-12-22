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
		return Fix{}, fmt.Errorf("finding %s does not say which port sshd uses, so turning on a "+
			"firewall could lock you out: %w", f.ID, err)
	}
	if !strings.Contains(f.Evidence["available"], "ufw") {
		if strings.Contains(f.Evidence["available"], "firewall-cmd") &&
			!strings.Contains(f.Evidence["available"], "pve-firewall") {
			return enableFirewalld(f, ports), nil
		}
		return Fix{}, fmt.Errorf("finding %s reports neither ufw nor firewalld, and Hostveil does "+
			"not write nftables or iptables rules", f.ID)
	}
	// Proxmox VE's own firewall manages the same chains. A default-deny INPUT
	// from ufw would drop the web interface on 8006 and the cluster's corosync
	// and migration traffic.
	if strings.Contains(f.Evidence["available"], "pve-firewall") {
		return Fix{}, fmt.Errorf("finding %s is on a Proxmox VE host, which has its own firewall; "+
			"turn that one on and leave ufw off", f.ID)
	}
	spelled := joinPorts(ports)
	commands := append(ufwAllow(ports), []string{"ufw", "--force", "enable"})

	return Fix{
		FindingID: f.ID,
		Label:     "Turn on ufw, allowing SSH on port " + spelled + " first",
		// One ordered procedure; EffectiveKind floors it to Review as exec.
		Kind: model.RemediationAuto,
		Actions: []Action{{
			Label: "Allow SSH on " + spelled + "/tcp, deny other incoming traffic by default, and " +
				"turn ufw on",
			Benefit: "Other machines can reach only SSH, and the ports you allow later.",
			Warning: "Other machines lose access to every port that no ufw rule allows, except " +
				spelled + "/tcp, right away. Ports that Docker publishes stay open, because Docker's own rules come first. " + noRollback + " " +
				"To undo it, run `ufw disable`.",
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
		return Fix{}, fmt.Errorf("finding %s does not say which port sshd uses, so denying incoming "+
			"traffic could lock you out: %w", f.ID, err)
	}
	switch f.Evidence["firewall"] {
	case "ufw":
	case "firewalld":
		if f.Evidence["zone"] == "" {
			return Fix{}, fmt.Errorf("finding %s does not name firewalld's default zone; scan again "+
				"before fixing", f.ID)
		}
		return firewalldDenyByDefault(f, ports), nil
	default:
		return Fix{}, fmt.Errorf("finding %s reports %q, and Hostveil can only change the default "+
			"policy of ufw and firewalld", f.ID, f.Evidence["firewall"])
	}
	spelled := joinPorts(ports)
	commands := append(ufwAllow(ports), []string{"ufw", "default", "deny", "incoming"}, []string{"ufw", "reload"})

	return Fix{
		FindingID: f.ID,
		Label:     "Allow SSH on port " + spelled + ", then deny incoming traffic by default",
		Kind:      model.RemediationAuto,
		Actions: []Action{{
			Label: "Allow SSH on " + spelled + "/tcp, then set ufw's default for incoming traffic to " +
				"deny",
			Benefit: "Other machines can reach only SSH and the ports that a ufw rule allows.",
			Warning: "Other machines lose access to every port that no ufw rule allows, except " + spelled + "/tcp, " +
				"right away. Ports that Docker publishes stay open, because Docker's own rules come " +
				"first. " + noRollback + " To undo it, run `ufw default allow incoming`.",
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
		Label:     "Turn on firewalld, allowing SSH on port " + spelled + " first",
		Kind:      model.RemediationAuto,
		Actions: []Action{{
			Label: "Allow SSH on " + spelled + "/tcp in firewalld's default zone, set the zone to " +
				"reject other traffic, and turn firewalld on",
			Benefit: "Other machines can reach only SSH and the services that firewalld's default " +
				"zone allows.",
			Warning: "Other machines lose access to every port that the default zone does not allow, " +
				"except " + spelled + "/tcp, as soon as firewalld starts. Ports that Docker " +
				"publishes stay open, because Docker's own rules come first. " + noRollback + " To " +
				"undo it, run `systemctl disable --now firewalld`.",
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
		Label: "Allow SSH on port " + spelled + ", then make firewalld's " + zone + " zone " +
			"reject other traffic by default",
		Kind: model.RemediationAuto,
		Actions: []Action{{
			Label: "Allow SSH on " + spelled + "/tcp in " + zone + ", set the zone's target to " +
				"default, and reload firewalld",
			Benefit: "Other machines can reach only SSH and what the firewalld zone allows.",
			Warning: "Other machines lose access to every port that the " + zone + " zone does not " +
				"allow, except " + spelled + "/tcp. The reload also removes rules that were added " +
				"without --permanent. " + noRollback + " To undo it, run `firewall-cmd --permanent " +
				"--zone=" + zone + " --set-target=ACCEPT && firewall-cmd --reload`.",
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
