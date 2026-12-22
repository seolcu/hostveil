package systemd

import (
	"fmt"
	"path"
	"strings"

	"github.com/seolcu/hostveil/internal/model"
)

// rule audits one property of one unit. Every fix is a drop-in that changes what
// the service can reach, and a service that needs it fails at its next start, so
// all of them are Review.
type rule struct {
	id    string
	title string
	// sev applies to a service running as root. sevNonRoot applies to any other
	// user; zero means the same as sev.
	sev        model.Severity
	sevNonRoot model.Severity
	desc       string
	// directive is the [Service] line that turns the protection on.
	directive string
	flagged   func(u unit) bool
}

// disabled reports whether systemd answered that a boolean protection is not on.
// An older systemd prints an empty value for a property it does not know, which is
// no evidence.
func disabled(v string) bool { return v != "" && v != "yes" }

// off reports whether an enumerated protection is disabled. ProtectSystem and
// ProtectHome have several enabled values (full, strict, read-only, tmpfs), and
// RestrictNamespaces can be the list of types still allowed. systemd prints every
// spelling of disabled as "no".
func off(v string) bool { return v == "no" }

var rules = []rule{
	{
		id:    "systemd.no-new-privileges",
		title: "A service can gain privileges while running",
		// A root service can already do anything, so this matters more for other
		// users.
		sev:        model.SeverityLow,
		sevNonRoot: model.SeverityMedium,
		desc: "NoNewPrivileges is off, so anything this service runs can gain privileges through a setuid binary; the standard way a foothold inside a service becomes a foothold outside it. " +
			"It costs nothing on a service that does not escalate, which is why it is the same protection the container domain checks for under the name no-new-privileges.",
		directive: "NoNewPrivileges=yes",
		flagged:   func(u unit) bool { return disabled(u.NoNewPrivileges) },
	},
	{
		id:    "systemd.protect-system",
		title: "A service can write anywhere on the system",
		// Worth most on a root service, which file permissions do not restrict.
		sev:        model.SeverityMedium,
		sevNonRoot: model.SeverityLow,
		desc: "ProtectSystem is off, so this service can write to /usr, /boot, and /etc. A compromised service that can edit /etc owns every login on the host; one that can write /usr can replace a binary something else runs as root. " +
			"ProtectSystem=full mounts those read-only for this service alone and needs no change to the program itself.",
		directive: "ProtectSystem=full",
		flagged:   func(u unit) bool { return off(u.ProtectSystem) },
	},
	{
		id:         "systemd.protect-home",
		title:      "A service can read every user's home directory",
		sev:        model.SeverityMedium,
		sevNonRoot: model.SeverityLow,
		desc: "ProtectHome is off, so this service can read /home, /root, and /run/user; the SSH private keys, cloud credentials, and password databases of everyone with an account on this host. " +
			"Almost no self-hosted service has any business there; ProtectHome=yes hides them from this service without affecting anything else.",
		directive: "ProtectHome=yes",
		flagged:   func(u unit) bool { return off(u.ProtectHome) },
	},
	{
		id:    "systemd.private-tmp",
		title: "A service shares /tmp with everything else on the host",
		sev:   model.SeverityLow,
		desc: "PrivateTmp is off, so this service reads and writes the same /tmp as every other process. That is the ground the symlink and hardlink races live on: another local process can predict a temporary file's name and have this service overwrite something it chooses. " +
			"PrivateTmp=yes gives the service a /tmp of its own.",
		directive: "PrivateTmp=yes",
		flagged:   func(u unit) bool { return disabled(u.PrivateTmp) },
	},
	{id: "systemd.private-devices", title: "A service can access host devices", sev: model.SeverityMedium, desc: "PrivateDevices is off, so a compromised service can reach physical and virtual device nodes exposed under /dev.", directive: "PrivateDevices=yes", flagged: func(u unit) bool { return disabled(u.PrivateDevices) }},
	{id: "systemd.protect-kernel-tunables", title: "A service can change kernel tunables", sev: model.SeverityMedium, desc: "ProtectKernelTunables is off, leaving /proc/sys and related kernel controls writable to a sufficiently privileged service.", directive: "ProtectKernelTunables=yes", flagged: func(u unit) bool { return disabled(u.ProtectKernelTunables) }},
	{id: "systemd.protect-kernel-modules", title: "A service can load or alter kernel modules", sev: model.SeverityMedium, desc: "ProtectKernelModules is off, so a compromised privileged service can modify the code running in the kernel.", directive: "ProtectKernelModules=yes", flagged: func(u unit) bool { return disabled(u.ProtectKernelModules) }},
	{id: "systemd.protect-control-groups", title: "A service can alter control groups", sev: model.SeverityMedium, desc: "ProtectControlGroups is off, allowing a privileged service to manipulate cgroups used to isolate and account for other workloads.", directive: "ProtectControlGroups=yes", flagged: func(u unit) bool { return disabled(u.ProtectControlGroups) }},
	{id: "systemd.protect-kernel-logs", title: "A service can read or alter kernel logs", sev: model.SeverityLow, desc: "ProtectKernelLogs is off, so a compromised service may obtain sensitive kernel diagnostics or interfere with them.", directive: "ProtectKernelLogs=yes", flagged: func(u unit) bool { return disabled(u.ProtectKernelLogs) }},
	{id: "systemd.protect-clock", title: "A service can change the system clock", sev: model.SeverityLow, desc: "ProtectClock is off, so a privileged service can alter system or hardware clocks and undermine logs, certificates, and scheduled work.", directive: "ProtectClock=yes", flagged: func(u unit) bool { return disabled(u.ProtectClock) }},
	{id: "systemd.restrict-suid-sgid", title: "A service can create setuid or setgid files", sev: model.SeverityMedium, desc: "RestrictSUIDSGID is off, leaving a path for a compromised service to create files that grant privileges when executed later.", directive: "RestrictSUIDSGID=yes", flagged: func(u unit) bool { return disabled(u.RestrictSUIDSGID) }},
	{id: "systemd.restrict-namespaces", title: "A service can create every namespace type", sev: model.SeverityMedium, desc: "RestrictNamespaces is off, exposing namespace-related kernel attack surface that most ordinary services do not need.", directive: "RestrictNamespaces=yes", flagged: func(u unit) bool { return off(u.RestrictNamespaces) }},
	{id: "systemd.lock-personality", title: "A service can change its execution personality", sev: model.SeverityLow, desc: "LockPersonality is off, allowing a compromised process to switch execution domains and reach compatibility code it normally would not use.", directive: "LockPersonality=yes", flagged: func(u unit) bool { return disabled(u.LockPersonality) }},
	{id: "systemd.memory-deny-write-execute", title: "A service can create writable executable memory", sev: model.SeverityMedium, desc: "MemoryDenyWriteExecute is off, so injected code can more easily create or modify executable memory. Some JIT runtimes legitimately require it.", directive: "MemoryDenyWriteExecute=yes", flagged: func(u unit) bool { return disabled(u.MemoryDenyWriteExecute) }},
}

func (r rule) severityFor(u unit) model.Severity {
	if !u.root() && r.sevNonRoot != 0 {
		return r.sevNonRoot
	}
	return r.sev
}

// dropInPath is where the fix writes. Drop-ins apply in file name order whichever
// directory they are in (systemd.unit(5)), so a vendor's 90-vendor.conf under
// /usr/lib beats 50-hostveil.conf under /etc. The name must sort after every
// drop-in systemd loaded; "" means neither name does, and there is no fix.
func dropInPath(unitID, loaded string) string {
	dir := "/etc/systemd/system/" + unitID + ".d/"
	last := ""
	for _, p := range strings.Fields(loaded) {
		b := path.Base(p)
		if b == "50-hostveil.conf" || b == "99-hostveil.conf" {
			continue
		}
		if b > last {
			last = b
		}
	}
	for _, name := range []string{"50-hostveil.conf", "99-hostveil.conf"} {
		if name > last {
			return dir + name
		}
	}
	return ""
}

// howToFix names the file to create, or the drop-in that would override it.
func howToFix(u unit, r rule) string {
	dropIn := dropInPath(u.ID, u.DropInPaths)
	if dropIn == "" {
		return fmt.Sprintf(
			"A drop-in that systemd loads after anything Hostveil could write is already in "+
				"place for this unit (%s), and drop-ins are applied in filename order whichever "+
				"directory they are in, so a new file under /etc/systemd/system/%s.d/ would be "+
				"overridden. Set `%s` in the file that sorts last, or rename it, then run "+
				"`systemctl daemon-reload` and `systemctl restart %s`.",
			u.DropInPaths, u.ID, r.directive, u.ID)
	}
	return fmt.Sprintf(
		"Create %s containing:\n\n    [Service]\n    %s\n\nThen run `systemctl daemon-reload` and `systemctl restart %s`. "+
			"Restart it while you are watching: these protections change what the service can reach, and a service that needs what one of them hides fails at start, where you will see it. "+
			"Remove the file to undo it.",
		dropIn, r.directive, u.ID)
}

func (r rule) finding(u unit) model.Finding {
	runAs := u.User
	if runAs == "" {
		runAs = "root (no User= set)"
	}
	return model.NewFinding(r.id, r.title, r.severityFor(u), model.SourceSystemd,
		model.RemediationReview,
		model.WithService(u.ID),
		// internal/fix cannot import this package, so the path travels with the
		// finding.
		model.WithMetadata("dropin", dropInPath(u.ID, u.DropInPaths)),
		model.WithDescription(r.desc),
		model.WithHowToFix(howToFix(u, r)),
		model.WithEvidence("unit", u.FragmentPath),
		model.WithEvidence("runs as", runAs),
	)
}
