package fix

import (
	"fmt"
	"io/fs"
	"strconv"
	"strings"

	"github.com/seolcu/hostveil/internal/model"
)

// registerFilePerms wires the file-permission fixes into the registry.
func registerFilePerms(r *Registry) {
	r.Register("fileperms.owner", buildRestoreRootOwner)
	for _, id := range []string{
		"fileperms.shadow",
		"fileperms.passwd",
		"fileperms.group",
		"fileperms.sshd-config",
		"fileperms.hostkey",
		"fileperms.gshadow",
		"fileperms.sudoers",
		"fileperms.sudoers-dropins",
		"fileperms.cron",
		"fileperms.systemd-units",
		"fileperms.docker-config",
		"fileperms.grub-config",
		"fileperms.grub2-config",
		"fileperms.at-allow",
		"fileperms.at-deny",
		"fileperms.cron-allow",
		"fileperms.cron-deny",
		"fileperms.crontab",
		"fileperms.crontab-readable",
		"fileperms.passwd-backup",
		"fileperms.compiler",
	} {
		r.Register(id, buildTightenMode)
	}
}

// filePermsBenefit is the Benefit of each finding buildTightenMode serves.
var filePermsBenefit = map[string]string{
	"agent.config-perms": "Stops other local accounts on this host reading the agent runtime's own " +
		"configuration, which can carry API keys and tool permissions.",
	"agent.secret-exposed": "Stops other local accounts reading a secret file the agent runtime keeps " +
		"in its state directory.",
	"fileperms.shadow": "Only root and the shadow group can read the password hashes, so other " +
		"accounts can no longer copy them and guess the passwords.",
	"fileperms.passwd": "Only root can change the account list, so no other account can add a user " +
		"or make itself root.",
	"fileperms.group": "Only root can change group members, so no other account can add itself to " +
		"sudo or docker.",
	"fileperms.sshd-config": "Only root can change the SSH server's settings, so no other account " +
		"can turn root or password logins back on.",
	"fileperms.hostkey": "Other accounts can no longer copy this server's SSH key and pretend to be " +
		"this server.",
	"fileperms.gshadow": "Only root and the shadow group can read group passwords and members.",
	"fileperms.sudoers": "Only root and the file's group can read the sudo rules, and only root can " +
		"change them.",
	"fileperms.sudoers-dropins": "Only root and the file's group can read the sudo rules in this " +
		"file, and only root can change them.",
	"fileperms.cron":          "Only root can change the scheduled jobs in /etc/cron.d, which can run as root.",
	"fileperms.systemd-units": "Only root can change the command that a systemd service runs.",
	"fileperms.docker-config": "Other accounts on this host can no longer read root's registry login " +
		"tokens and use them to pull or push your images.",
	"fileperms.grub-config":  "Only root can read or change how this host starts.",
	"fileperms.grub2-config": "Only root can read or change how this host starts.",
	"fileperms.at-allow":     "Only root can change who is allowed to use `at`.",
	"fileperms.at-deny":      "Only root can change who is not allowed to use `at`.",
	"fileperms.cron-allow":   "Only root can change who is allowed to use cron.",
	"fileperms.cron-deny":    "Only root can change who is not allowed to use cron.",
	"fileperms.crontab": "Only root can change the scheduled jobs in /etc/crontab, which can run as " +
		"root.",
	"fileperms.crontab-readable": "Only root can see which commands its scheduled jobs run and when. " +
		"The jobs keep running, because cron reads the file as root.",
	"fileperms.passwd-backup": "Only root can change the backup of the account list, so restoring it " +
		"brings back only what root saved.",
	"fileperms.compiler": "Only root and the file's group can run the compiler, so an attacker with " +
		"another local account cannot use it to build attack tools here.",
}

// tighten returns the mode with every permission bit outside mask cleared, and
// nothing else changed. Assigning the rule's mode directly could grant access:
// /etc/shadow at 0604 under a 0640 rule would gain a group read bit.
//
// The bits outside the permission triplet are kept. Dropping setuid, setgid or
// sticky would be a second change, and dropping ModeDir would make planModes see
// a compliant directory as different and write a checkpoint for it.
func tighten(current fs.FileMode, mask fs.FileMode) fs.FileMode {
	return current&^fs.ModePerm | (current.Perm() & mask)
}

// splitPaths splits an evidence path list. It does not trim, because leading and
// trailing whitespace are part of a filename.
func splitPaths(raw string) []string {
	var paths []string
	for _, p := range strings.Split(raw, model.PathListSeparator) {
		if p != "" {
			paths = append(paths, p)
		}
	}
	return paths
}

func buildTightenMode(f model.Finding) (Fix, error) {
	paths := splitPaths(f.Evidence["paths"])
	if len(paths) == 0 {
		return Fix{}, fmt.Errorf("finding %s does not name any files; scan again before fixing", f.ID)
	}

	expected := f.Evidence["expected"]
	if expected == "" {
		return Fix{}, fmt.Errorf("finding %s does not say which permissions the files should have; "+
			"scan again before fixing", f.ID)
	}
	// The checker formats it with %#o, so "0640" is octal.
	n, err := strconv.ParseUint(strings.TrimPrefix(expected, "0o"), 8, 32)
	if err != nil {
		return Fix{}, fmt.Errorf("finding %s gives the expected permissions as %q, which Hostveil "+
			"cannot read: %w", f.ID, expected, err)
	}
	mask := fs.FileMode(n).Perm()

	label := fmt.Sprintf("Limit permissions to %#o", mask)
	if len(paths) == 1 {
		label = fmt.Sprintf("Limit the permissions of %s to %#o", paths[0], mask)
	}

	return Fix{
		Label: label,
		Kind:  model.RemediationAuto,
		Actions: []Action{{
			Label:    label,
			Benefit:  filePermsBenefit[f.ID],
			Kind:     ActionMode,
			Paths:    paths,
			SafeRoot: f.Evidence["root"],
			Mode:     func(cur fs.FileMode) fs.FileMode { return tighten(cur, mask) },
		}},
	}, nil
}

// buildRestoreRootOwner gives the files back to root, user only. The right group
// differs by distribution, so it is left as it is.
func buildRestoreRootOwner(f model.Finding) (Fix, error) {
	paths := splitPaths(f.Evidence["owner-paths"])
	if len(paths) == 0 {
		return Fix{}, fmt.Errorf("finding %s does not name any files; scan again before fixing", f.ID)
	}
	root := 0
	return Fix{
		Label: "Make root the owner of " + strings.Join(paths, ", "), Kind: model.RemediationReview,
		IndividualOnly: true,
		Actions: []Action{{
			Label: "Make root the owner of each file and keep its group",
			Benefit: "The account that owned these files loses the access that came with owning " +
				"them. In the case of /etc/shadow, that is every password hash.",
			Warning: "If a service runs as that account and needs one of these files, it can no " +
				"longer read or write it. If several files changed owner at once, other files are " +
				"probably affected too, for example by a backup restored as the wrong user or an " +
				"archive that kept its own owners. Hostveil can roll this back, which restores the " +
				"previous owner.",
			Kind: ActionMode, Paths: paths,
			Mode:     func(cur fs.FileMode) fs.FileMode { return cur },
			ChownUID: &root,
		}},
	}, nil
}
