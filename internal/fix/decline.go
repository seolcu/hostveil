package fix

import "strings"

// WhyNoFix returns one sentence saying what stops Hostveil fixing a finding,
// or "" for a finding that has a fix.
//
// The argument for each of these lives in the doc comment on Default(), which
// is where a maintainer edits it and where TestEveryFindingIsEitherFixableOr
// DeclinedOnPurpose reads it. That comment is several pages long and no user
// will ever see it; this is the same decision, one sentence at a time, on its
// way to the finding it is about.
//
// The two are pinned against each other: internal/docs asserts that every
// finding named in the register has an entry here and that every entry here
// names a finding the register declines. Neither may grow without the other.
//
// A glob entry (sysctl.*, systemd.*) covers a whole domain, and the register
// uses one exactly where the reason is shared. Exact IDs win over
// globs, so a domain can state its shared reason and still say something
// specific about one member.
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

// DeclinedIDs lists every pattern with a decline reason. Tests enumerate this
// list directly.
func DeclinedIDs() []string {
	out := make([]string, 0, len(declineReasons))
	for id := range declineReasons {
		out = append(out, id)
	}
	return out
}

// declineReasons is the register in Default()'s doc comment, one sentence at
// a time. Each answers the question a user has looking at a finding
// with no button on it: not "what is wrong" (the finding already said that)
// but "why is Hostveil not doing anything about it".
//
// Every sentence is drawn from an argument already made in that comment. None
// of them is a summary of the finding, because a summary would be the one
// thing the reader already has.
//
// The agent findings used to share one sentence, because the register argued
// all seven jointly: none of them could be edited without an editor that
// keeps JSON5 comments. internal/json5 is that editor, four of the seven are
// registered now, and the three left each say something different, which is
// what the shared sentence had been hiding.
var declineReasons = map[string]string{
	// forensic
	"forensic.auditd-missing":      "Installing and enabling a new daemon is a package decision, and auditd's default rules and disk use are yours to accept.",
	"forensic.time-unsynced":       "Which time server to trust is not written anywhere on this host, and a wrong one moves every timestamp in every log.",
	"forensic.weblog-no-size":      "Every parser of this log (fail2ban filters, log shippers, traffic reports) expects its current format, and Hostveil cannot see which of them read it.",
	"forensic.no-remote-log":       "Remote logging needs a second machine to receive it, which no change on this one can create.",
	"forensic.docker-log-disabled": "Changing Docker's log driver requires restarting the Docker daemon, which stops every running container.",

	// backup
	"backup.none-configured": "Choosing a backup tool, off-host storage destination, and encryption passphrase is an operator decision Hostveil cannot invent.",

	// compose
	"compose.dr005": "Moving the value into an env_file is a two-file change one action cannot make, and a secret already in backups and git history needs rotating instead.",
	"compose.ds012": "The right healthcheck depends on what the service exposes, and a guessed probe marks a working container unhealthy and stalls whatever waits on it.",

	// firewall

	// updates

	// cve
	"cve.unpatched-host":  "No package update carries a patch the distribution has not published, and replacing a distribution package by hand is not a change Hostveil can make or roll back.",
	"cve.unpatched-image": "Re-pulling the tag is the only action Hostveil has here, and no rebuild of the image carries a patch upstream has not published.",

	// ports
	"ports.exposed":        "The remediation is enabling a firewall, which can lock you out of a host reached over SSH; fixing the firewall clears this finding as a side effect.",
	"ports.tunnel-exposed": "Enabling Cloudflare Access requires a Zero Trust team name and application AUD tag from your Cloudflare account, which Hostveil cannot generate.",

	// proxy
	"proxy.crowdsec-no-bouncer": "Choosing between a firewall bouncer and a reverse-proxy bouncer depends on which firewall backend and proxy this host runs, and installing packages is an operator decision.",

	// accounts
	"proxmox.webui-open":         "Which network is the management network is not written anywhere Hostveil can read, and a wrong guess locks you out of the hypervisor's interface; LISTEN_IP also breaks clusters across subnets.",
	"proxmox.root-no-tfa":        "A second factor is a device a person holds, and Hostveil must never enrol a credential on anyone's behalf.",
	"proxmox.lxc-privileged":     "Converting a privileged LXC container to unprivileged requires backing up and restoring it with UID remapping, which cannot be done as a single file edit.",
	"proxmox.lxc-weak-isolation": "Removing LXC nesting, mount, or AppArmor overrides can break workloads running inside the guest until migrated to an unprivileged container or VM.",
	"accounts.sudo-nopasswd":     "The grant comes from sudo -l, so nothing says which file, line, or group rule to edit; there is nowhere for an edit to point.",
	"accounts.duplicate-uid":     "Changing a UID requires migrating every file it owns across filesystems, which cannot be represented or rolled back as one action.",

	// fileperms

	// agent

	// dockerd

	// systemd
}
