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
		"Closes the setuid escalation path out of this unit: a compromised process cannot gain " +
			"more privilege than the service already had, the same protection compose.ds006 gives a " +
			"container.",
		"Closes the setuid path out of this service. A service that " +
			"escalates (anything calling a setuid helper) stops working, and it " +
			"stops at the next restart."},
	{"systemd.protect-clock", "ProtectClock", "yes",
		"Stops the unit changing the system or hardware clock, closing off a way a compromised " +
			"service could hide its tracks by tampering with timestamps or break time-based " +
			"authentication.",
		"Only time-sync daemons (chronyd, ntpd, systemd-timesyncd) legitimately need " +
			"to change the system or hardware clock. A service that is not one of " +
			"those stops being able to, at the next restart."},
	{"systemd.lock-personality", "LockPersonality", "yes",
		"Stops the unit switching to an alternate execution personality, closing an old technique " +
			"for bypassing ASLR.",
		"Needing an alternate execution personality is rare outside emulation and " +
			"compatibility layers. An ordinary service is unaffected; one that " +
			"needs one fails at the next restart."},
	{"systemd.restrict-suid-sgid", "RestrictSUIDSGID", "yes",
		"Stops the unit creating new setuid or setgid files, closing a persistence and " +
			"privilege-escalation path a compromised service could otherwise leave behind for later.",
		"Only a service that itself creates setuid or setgid files: a package " +
			"manager, an installer: needs this off. An ordinary network daemon " +
			"does not create such files and is unaffected."},
	{"systemd.protect-kernel-logs", "ProtectKernelLogs", "yes",
		"Stops the unit reading /dev/kmsg directly, closing an information-leak path that can hand " +
			"an attacker kernel addresses useful for a further exploit.",
		"Only a service that reads kernel logs directly: a diagnostics tool, an " +
			"agent reading /dev/kmsg: needs this off. Most services never touch it."},
	{"systemd.protect-kernel-modules", "ProtectKernelModules", "yes",
		"Stops the unit loading or removing kernel modules itself, closing a direct path to " +
			"running arbitrary code in kernel space from what should be an ordinary service.",
		"Only a service that loads or removes kernel modules itself at runtime " +
			"needs this off. Modules loaded at boot are unaffected."},
}

// riskySystemdDirectives are the eight protections that each break a kind of
// service the unit file does not reveal. They are IndividualOnly, because
// `fix --all --review` would otherwise turn them on for every unit at once.
var riskySystemdDirectives = []systemdDirective{
	{"systemd.private-tmp", "PrivateTmp", "yes",
		"Gives the service a /tmp of its own, so another local process can no longer race it with a predictable temporary file name.",
		"Two services that hand each other files through /tmp stop seeing each other's files, and anything this service left in /tmp is not there after the restart."},
	{"systemd.protect-home", "ProtectHome", "yes",
		"Hides /home, /root and /run/user from the service, so a compromise of it cannot read anyone's SSH keys or cloud credentials.",
		"A service whose data or configuration lives in a home directory (a media server pointed at ~/Videos, a sync client) cannot reach it after the restart and fails or comes up empty."},
	{"systemd.protect-system", "ProtectSystem", "full",
		"Mounts /usr, /boot and /etc read-only for this service alone, so a compromise of it cannot replace a binary or edit a login file.",
		"A service that writes its own configuration under /etc or updates files under /usr (a package manager, a self-updating agent) fails when it tries."},
	{"systemd.private-devices", "PrivateDevices", "yes",
		"Gives the service a minimal /dev with no physical devices, so a compromise of it cannot reach disks, GPUs or other device nodes directly.",
		"A service that uses hardware (GPU transcoding, a USB or serial device, a TUN interface for a VPN) loses it after the restart."},
	{"systemd.protect-kernel-tunables", "ProtectKernelTunables", "yes",
		"Makes /proc/sys and /sys read-only for the service, so a compromise of it cannot change kernel networking or security settings.",
		"A service that manages kernel settings intentionally (a VPN enabling IP forwarding, a network manager, a container runtime) cannot after the restart."},
	{"systemd.protect-control-groups", "ProtectControlGroups", "yes",
		"Makes the cgroup tree read-only for the service, so a compromise of it cannot loosen the limits that isolate other workloads.",
		"Container runtimes and anything that creates or manages cgroups itself (Docker, containerd, Kubernetes, LXC) stop working after the restart."},
	{"systemd.restrict-namespaces", "RestrictNamespaces", "yes",
		"Stops the service creating namespaces, removing kernel attack surface that most daemons never use.",
		"Container runtimes, sandboxes, browsers and anything else that isolates its children with namespaces fail to start them after the restart."},
	{"systemd.memory-deny-write-execute", "MemoryDenyWriteExecute", "yes",
		"Stops the service creating memory that is both writable and executable, which is how injected code usually gets to run.",
		"JIT runtimes (Node.js, Java, .NET, PHP with JIT, LuaJIT, browsers) need exactly that memory and crash or refuse to start after the restart."},
}

// systemdRollbackNote is the reassurance every risky Warning carries.
const systemdRollbackNote = "The drop-in is a new file with a checkpoint, so rolling it back deletes it; restart the service while you are watching."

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
		return Fix{}, fmt.Errorf("no drop-in filename for %s would sort after the ones systemd "+
			"has already loaded for %s, so any file written here would be overridden", f.ID, f.Service)
	}
	unit := f.Service
	if unit == "" {
		return Fix{}, fmt.Errorf("finding %s names no unit", f.ID)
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
