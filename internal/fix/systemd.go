package fix

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"github.com/seolcu/hostveil/internal/model"
)

// registerSystemd registers the systemd fixes, one drop-in edit each. All of
// them are Review, because a service that needs what the directive takes away
// fails at its next restart: the checker declares it for the narrow ones, and
// the risky ones declare it themselves.
func registerSystemd(r *Registry) {
	for _, d := range narrowSystemdDirectives {
		r.Register(d.id, d.build)
	}
	for _, d := range riskySystemdDirectives {
		r.Register(d.id, d.buildRisky)
	}
}

type systemdDirective struct {
	id, key, value, benefit, warning string
}

func (d systemdDirective) build(f model.Finding) (Fix, error) {
	return systemdDropIn(f, d.key, d.value, d.benefit, d.warning)
}

// narrowSystemdDirectives each close one capability that few services need, so an
// operator can tell from the Warning whether this unit is one of them.
var narrowSystemdDirectives = []systemdDirective{
	{"systemd.no-new-privileges", "NoNewPrivileges", "yes",
		"Programs in this service can no longer gain more privileges than it started with.",
		"A service that uses sudo or another setuid program stops working at the next restart."},
	{"systemd.protect-clock", "ProtectClock", "yes",
		"An attacker who takes over this service can no longer change the clock to hide what they " +
			"did or to break logins that depend on the time.",
		"Only time services (chronyd, ntpd, systemd-timesyncd) need to change the clock. Any other " +
			"service that does so fails after the next restart."},
	{"systemd.lock-personality", "LockPersonality", "yes",
		"Programs in this service can no longer turn off protections such as random memory addresses " +
			"by switching to an old compatibility mode.",
		"Few programs outside emulators need another execution mode. One that does fails at the next " +
			"restart."},
	{"systemd.restrict-suid-sgid", "RestrictSUIDSGID", "yes",
		"An attacker who takes over this service can no longer leave behind a file that gives its " +
			"owner's rights to whoever runs it.",
		"A service that creates setuid or setgid files, such as a package manager or an installer, " +
			"stops working at the next restart. Ordinary network services do not create them."},
	{"systemd.protect-kernel-logs", "ProtectKernelLogs", "yes",
		"This service can no longer read the kernel log, which can contain memory addresses that " +
			"help an attacker.",
		"A service that reads the kernel log, such as a diagnostics tool or a log collector, can no " +
			"longer do so after the next restart. Most services never read it."},
	{"systemd.protect-kernel-modules", "ProtectKernelModules", "yes",
		"An attacker who takes over this service can no longer load code into the kernel as a module.",
		"A service that loads or removes kernel modules while it runs can no longer do so after the " +
			"next restart. Modules loaded at boot are not affected."},
}

// riskySystemdDirectives are the eight protections that each break a kind of
// service the unit file does not reveal. They are IndividualOnly, because
// `fix --all --review` would otherwise turn them on for every unit at once.
var riskySystemdDirectives = []systemdDirective{
	{"systemd.private-tmp", "PrivateTmp", "yes",
		"The service gets its own /tmp, so other local programs can no longer trick it through " +
			"temporary files.",
		"Services that pass each other files through /tmp no longer see each other's files. Files " +
			"that this service left in /tmp are not there after the restart."},
	{"systemd.protect-home", "ProtectHome", "yes",
		"An attacker who takes over this service can no longer read SSH keys or cloud credentials in " +
			"/home, /root and /run/user.",
		"A service that keeps data or settings in a home directory (a media server that reads " +
			"~/Videos, a sync client) cannot reach them after the restart. It fails or starts empty."},
	{"systemd.protect-system", "ProtectSystem", "full",
		"/usr, /boot and /etc become read-only for this service, so an attacker who takes it over " +
			"can no longer replace programs or change logins.",
		"A service that writes its own settings under /etc or updates files under /usr (a package " +
			"manager, a program that updates itself) fails when it tries."},
	{"systemd.private-devices", "PrivateDevices", "yes",
		"The service sees only basic devices such as /dev/null, so an attacker who takes it over can " +
			"no longer reach disks or GPUs directly.",
		"A service that uses hardware (GPU transcoding, a USB or serial device, a VPN tunnel) loses " +
			"it after the restart."},
	{"systemd.protect-kernel-tunables", "ProtectKernelTunables", "yes",
		"/proc/sys and /sys become read-only for this service, so an attacker who takes it over can " +
			"no longer change kernel settings.",
		"A service that changes kernel settings (a VPN that turns on IP forwarding, a network " +
			"manager, a container runtime) can no longer do so after the restart."},
	{"systemd.protect-control-groups", "ProtectControlGroups", "yes",
		"Control groups become read-only for this service, so an attacker who takes it over can no " +
			"longer lift the limits on other services.",
		"Container runtimes (Docker, containerd, Kubernetes, LXC) and other programs that manage " +
			"control groups stop working after the restart."},
	{"systemd.restrict-namespaces", "RestrictNamespaces", "yes",
		"The service can no longer create namespaces, a kernel feature that attackers have used to " +
			"become root and that most services never need.",
		"Container runtimes, sandboxes, browsers and other programs that isolate their processes " +
			"with namespaces fail to start them after the restart."},
	{"systemd.memory-deny-write-execute", "MemoryDenyWriteExecute", "yes",
		"The service can no longer create memory that is both writable and executable, which makes " +
			"it harder for an attacker to run code they inject.",
		"Programs that compile code while they run (Node.js, Java, .NET, PHP with JIT, LuaJIT, " +
			"browsers) need this memory. They crash or do not start after the restart."},
}

// systemdRollbackNote is the reassurance every risky Warning carries.
const systemdRollbackNote = "Watch the service as it restarts. Hostveil can roll this back by " +
	"deleting the new file. After rolling back, run `systemctl daemon-reload` and restart the " +
	"service."

func (d systemdDirective) buildRisky(f model.Finding) (Fix, error) {
	fx, err := systemdDropIn(f, d.key, d.value, d.benefit, d.warning+" "+systemdRollbackNote)
	// Declared here so the docs read Review from the registry; the edit's own
	// shape is Auto's.
	fx.Kind = model.RemediationReview
	fx.IndividualOnly = true
	return fx, err
}

// serviceDirective matches an assignment of the directive's key anywhere in the
// file.
func serviceDirective(key string) *regexp.Regexp {
	return regexp.MustCompile(`(?mi)^[ \t]*` + regexp.QuoteMeta(key) + `[ \t]*=.*$`)
}

// systemdDropIn builds the edit that turns one [Service] directive on, at the
// path internal/check/systemd worked out and its how-to-fix names.
func systemdDropIn(f model.Finding, key, value, benefit, warning string) (Fix, error) {
	// Empty means every name Hostveil could write sorts before a drop-in that
	// is already loaded. systemd applies drop-ins in filename order whichever
	// directory they live in, so the file would change nothing.
	path := f.Metadata["dropin"]
	if path == "" {
		return Fix{}, fmt.Errorf("cannot fix %s with a new drop-in: %s already has one that loads "+
			"after any file Hostveil could write and would override it", f.ID, f.Service)
	}
	unit := f.Service
	if unit == "" {
		return Fix{}, fmt.Errorf("finding %s does not name a service; scan again before fixing", f.ID)
	}
	line := key + "=" + value

	return Fix{
		FindingID: f.ID,
		Label:     "Write " + path,
		Kind:      model.RemediationAuto, // one action; the checker asks for Review
		Actions: []Action{{
			Label:           "Set " + line + " for " + unit,
			Benefit:         benefit,
			Warning:         warning,
			Kind:            ActionEdit,
			Path:            path,
			CreateIfMissing: true,
			// systemd reads unit files once, so the re-check still reports the
			// finding until this has run.
			TakesEffectOn: "`systemctl daemon-reload && systemctl restart " + unit + "`",
			Transform:     setServiceDirective(key, line),
		}},
	}, nil
}

// setServiceDirective returns the transform that leaves the file with one
// assignment of key, set to line. A file with no [Service] section gets one,
// because systemd ignores a directive that belongs to no section.
func setServiceDirective(key, line string) func([]byte) ([]byte, error) {
	re := serviceDirective(key)
	return func(in []byte) ([]byte, error) {
		if len(bytes.TrimSpace(in)) == 0 {
			return []byte("[Service]\n" + line + "\n"), nil
		}
		if m := re.Find(in); m != nil {
			if strings.EqualFold(strings.Join(strings.Fields(string(m)), ""), line) {
				return in, nil
			}
			return re.ReplaceAll(in, []byte(line)), nil
		}

		out := string(in)
		if !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		// Append under the last [Service] section. The end of the file may be
		// inside [Unit] or [Install], where systemd ignores the directive.
		idx := regexp.MustCompile(`(?mi)^\[Service\][ \t]*$`).FindAllStringIndex(out, -1)
		if len(idx) == 0 {
			return []byte(out + "\n[Service]\n" + line + "\n"), nil
		}
		start := idx[len(idx)-1][1]
		end := len(out)
		if next := regexp.MustCompile(`(?m)^\[`).FindStringIndex(out[start:]); next != nil {
			end = start + next[0]
			// Insert above the blank line that separates the sections, so the
			// directive does not look like part of the next one.
			for end > start && strings.HasSuffix(out[:end], "\n\n") {
				end--
			}
		}
		return []byte(out[:end] + line + "\n" + out[end:]), nil
	}
}
