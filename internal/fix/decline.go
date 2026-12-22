package fix

import "strings"

// WhyNoFix returns one sentence saying what stops Hostveil fixing a finding, or
// "" for a finding that has a fix. Exact IDs win over a domain-wide entry such
// as "systemd.*". internal/docs checks that these entries and the register in
// Default's doc comment name the same findings.
func WhyNoFix(id string) string {
	if r, ok := declineReasons[id]; ok {
		return r
	}
	if src, _, ok := strings.Cut(id, "."); ok {
		if r, ok := declineReasons[src+".*"]; ok {
			return r
		}
	}
	return ""
}

// DeclinedIDs lists every pattern with a decline reason. Only tests call it;
// it is exported for internal/docs.
func DeclinedIDs() []string {
	out := make([]string, 0, len(declineReasons))
	for id := range declineReasons {
		out = append(out, id)
	}
	return out
}

// declineReasons gives each finding declined in Default's doc comment one
// sentence for the user, saying why Hostveil does nothing about it.
var declineReasons = map[string]string{
	// forensic
	"forensic.auditd-missing": "auditd is a new service with its own rules and disk use, so " +
		"installing it is your choice.",
	"forensic.time-unsynced": "Hostveil cannot know which time server you trust, and a " +
		"wrong one would make the time in every log wrong.",
	"forensic.weblog-no-size": "Other programs, such as fail2ban or a traffic report, may " +
		"read this log in its current format, and Hostveil cannot tell which ones do.",
	"forensic.no-remote-log": "This needs a second machine to receive the logs.",
	"forensic.docker-log-disabled": "Docker has to restart to change this, and that usually stops " +
		"every running container.",

	// backup
	"backup.none-configured": "The backup tool, the place to keep backups and the passphrase are " +
		"your choice, so Hostveil does not set them up.",

	// compose
	"compose.dr005": "Two files have to change, the Compose file and the env_file, and a fix can " +
		"only change one. If the secret is already in a backup or in git, change the secret itself " +
		"as well.",
	"compose.ds012": "The right test depends on the service. A wrong one marks a working container " +
		"as unhealthy and holds up services that wait for it.",

	// cve
	"cve.unpatched-host": "Your distribution has not released a fix yet, and Hostveil cannot " +
		"replace its package with another one safely.",
	"cve.unpatched-image": "The project behind the image has not released a fix yet, so downloading " +
		"the image again does not help.",

	// ports
	"ports.exposed": "The fix is to turn on a firewall, which can lock you out of SSH. Fix " +
		"the firewall finding, and this one goes away as well.",
	"ports.tunnel-exposed": "Cloudflare Access needs a team name and an application AUD tag from " +
		"your Cloudflare account, which Hostveil does not have.",

	// proxy
	"proxy.crowdsec-no-bouncer": "Choosing between a firewall bouncer and a reverse-proxy bouncer depends on which firewall backend and proxy this host runs, and installing packages is an operator decision.",

	// accounts
	"proxmox.webui-open":         "Which network is the management network is not written anywhere Hostveil can read, and a wrong guess locks you out of the hypervisor's interface; LISTEN_IP also breaks clusters across subnets.",
	"proxmox.root-no-tfa":        "A second factor is a device a person holds, and Hostveil must never enrol a credential on anyone's behalf.",
	"proxmox.lxc-privileged":     "Converting a privileged LXC container to unprivileged requires backing up and restoring it with UID remapping, which cannot be done as a single file edit.",
	"proxmox.lxc-weak-isolation": "Removing LXC nesting, mount, or AppArmor overrides can break workloads running inside the guest until migrated to an unprivileged container or VM.",
	"accounts.sudo-nopasswd": "`sudo -l` shows that the rule exists but not which file, line or " +
		"group it comes from, so Hostveil does not know what to edit.",
	"accounts.duplicate-uid": "Changing a UID also means changing the owner of every file the " +
		"account has on every disk, and Hostveil cannot do or roll that back as one step.",
}
