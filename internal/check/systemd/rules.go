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
		desc: "NoNewPrivileges is off, so a program in this service can gain more privileges through " +
			"a setuid file, which runs with its owner's rights. An attacker who takes over the " +
			"service may use that to become root. Most services never need this.",
		directive: "NoNewPrivileges=yes",
		flagged:   func(u unit) bool { return disabled(u.NoNewPrivileges) },
	},
	{
		id:    "systemd.protect-system",
		title: "A service can write to system directories",
		// Worth most on a root service, which file permissions do not restrict.
		sev:        model.SeverityMedium,
		sevNonRoot: model.SeverityLow,
		desc: "ProtectSystem is off, so if this service runs as root, it can write to /usr, /boot " +
			"and /etc. An attacker who takes it over can then change logins in /etc or replace " +
			"programs in /usr. ProtectSystem=full makes these directories read-only for this service " +
			"alone.",
		directive: "ProtectSystem=full",
		flagged:   func(u unit) bool { return off(u.ProtectSystem) },
	},
	{
		id:         "systemd.protect-home",
		title:      "A service can read users' home directories",
		sev:        model.SeverityMedium,
		sevNonRoot: model.SeverityLow,
		desc: "ProtectHome is off, so systemd does not keep this service out of /home, /root and " +
			"/run/user, where SSH private keys, cloud credentials and password databases are kept. " +
			"ProtectHome=yes hides these directories from this service alone. Few services need them.",
		directive: "ProtectHome=yes",
		flagged:   func(u unit) bool { return off(u.ProtectHome) },
	},
	{
		id:    "systemd.private-tmp",
		title: "A service shares /tmp with other programs",
		sev:   model.SeverityLow,
		desc: "PrivateTmp is off, so this service uses the same /tmp as every other program. Another " +
			"local program can guess the name of a temporary file and trick this service into " +
			"overwriting a file. PrivateTmp=yes gives the service its own /tmp.",
		directive: "PrivateTmp=yes",
		flagged:   func(u unit) bool { return disabled(u.PrivateTmp) },
	},
	{id: "systemd.private-devices", title: "A service can access host devices", sev: model.SeverityMedium, desc: "PrivateDevices " +
		"is off, so an attacker who takes over this service may reach disks and other devices under " +
		"/dev.", directive: "PrivateDevices=yes", flagged: func(u unit) bool { return disabled(u.PrivateDevices) }},
	{id: "systemd.protect-kernel-tunables", title: "A service can change kernel settings", sev: model.SeverityMedium, desc: "ProtectKernelTunables " +
		"is off, so if this service runs as root, it can change kernel settings under /proc/sys and " +
		"/sys.", directive: "ProtectKernelTunables=yes", flagged: func(u unit) bool { return disabled(u.ProtectKernelTunables) }},
	{id: "systemd.protect-kernel-modules", title: "A service can load kernel modules", sev: model.SeverityMedium, desc: "ProtectKernelModules " +
		"is off, so an attacker who takes over this service while it runs as root can load code into " +
		"the kernel.", directive: "ProtectKernelModules=yes", flagged: func(u unit) bool { return disabled(u.ProtectKernelModules) }},
	{id: "systemd.protect-control-groups", title: "A service can change control groups", sev: model.SeverityMedium, desc: "ProtectControlGroups " +
		"is off, so if this service runs as root, it can change control groups. The kernel uses them " +
		"to limit the memory and CPU of other services.", directive: "ProtectControlGroups=yes", flagged: func(u unit) bool { return disabled(u.ProtectControlGroups) }},
	{id: "systemd.protect-kernel-logs", title: "A service can read the kernel log", sev: model.SeverityLow, desc: "ProtectKernelLogs " +
		"is off, so an attacker who takes over this service may read the kernel log, which can help " +
		"with further attacks, or clear it.", directive: "ProtectKernelLogs=yes", flagged: func(u unit) bool { return disabled(u.ProtectKernelLogs) }},
	{id: "systemd.protect-clock", title: "A service can change the system clock", sev: model.SeverityLow, desc: "ProtectClock " +
		"is off, so if this service runs as root, it can change the clock. A wrong clock makes logs " +
		"misleading and breaks certificates and scheduled jobs.", directive: "ProtectClock=yes", flagged: func(u unit) bool { return disabled(u.ProtectClock) }},
	{id: "systemd.restrict-suid-sgid", title: "A service can create setuid or setgid files", sev: model.SeverityMedium, desc: "RestrictSUIDSGID " +
		"is off, so an attacker who takes over this service can leave a file behind that gives its " +
		"owner's rights to whoever runs it.", directive: "RestrictSUIDSGID=yes", flagged: func(u unit) bool { return disabled(u.RestrictSUIDSGID) }},
	{id: "systemd.restrict-namespaces", title: "A service can create any type of namespace", sev: model.SeverityMedium, desc: "RestrictNamespaces " +
		"is off. Namespaces are the kernel feature that containers are built on. Most services do " +
		"not need them, and kernel bugs in this area have let attackers become root.", directive: "RestrictNamespaces=yes", flagged: func(u unit) bool { return off(u.RestrictNamespaces) }},
	{id: "systemd.lock-personality", title: "A service can change its execution mode", sev: model.SeverityLow, desc: "LockPersonality " +
		"is off, so a program in this service can switch the kernel to an old compatibility mode, " +
		"which can turn off protections such as random memory addresses.", directive: "LockPersonality=yes", flagged: func(u unit) bool { return disabled(u.LockPersonality) }},
	{id: "systemd.memory-deny-write-execute", title: "A service can create memory that is writable " +
		"and executable", sev: model.SeverityMedium, desc: "MemoryDenyWriteExecute " +
		"is off, so an attacker who injects code into this service can run it more easily. Some " +
		"programs need this kind of memory, such as Node.js and Java.", directive: "MemoryDenyWriteExecute=yes", flagged: func(u unit) bool { return disabled(u.MemoryDenyWriteExecute) }},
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
			"Another drop-in (an extra settings file) for this service loads after any file Hostveil "+
				"could write: %s. systemd applies drop-ins in the order of their filenames, so a new "+
				"file under /etc/systemd/system/%s.d/ would be overridden. Set `%s` in the file that "+
				"sorts last, or rename that file. Then run `systemctl daemon-reload` and `systemctl "+
				"restart %s`.",
			u.DropInPaths, u.ID, r.directive, u.ID)
	}
	return fmt.Sprintf(
		"Create %s containing:\n\n    [Service]\n    %s\n\nThen run `systemctl daemon-reload` and "+
			"`systemctl restart %s`. Watch the service as it restarts, because it may fail if it "+
			"needs what this setting blocks. To undo it, remove the file and run the same two "+
			"commands.",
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
