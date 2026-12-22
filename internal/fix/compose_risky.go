package fix

import (
	"fmt"
	"strings"

	"github.com/seolcu/hostveil/internal/compose"
	"github.com/seolcu/hostveil/internal/model"
)

// registerComposeRisky wires the compose fixes that can break a deployment which
// set the key intentionally. Each is a Review with a Warning and IndividualOnly,
// so the person who knows the service reads the Warning first.
func registerComposeRisky(r *Registry) {
	r.Register("compose.ds001", buildRemovePrivileged)
	r.Register("compose.ds005", buildRemoveCapability)
	r.Register("compose.dr001", buildRemoveHostNetwork)
	r.Register("compose.ds020", buildRemoveHostPid)
	r.Register("compose.ds021", buildRemoveHostIpc)
	r.Register("compose.ds026", buildRemoveHostUserns)
	r.Register("compose.ds023", buildRemoveSeccompUnconfined)
	r.Register("compose.ds024", buildRemoveAppArmorUnconfined)
	r.Register("compose.ds016", buildRemoveDockerSocket)
	r.Register("compose.ds017", buildMountReadOnly)
	r.Register("compose.ds022", buildReadOnlyRootfs)
	r.Register("compose.ds009", buildRunAsNonRoot)
}

// composeKeyTarget is the one file that sets what a removal takes out. If two
// files carry the line, deleting it from one leaves the other in force, so the
// fix is declined.
func composeKeyTarget(f model.Finding, has func(compose.Service) bool) (string, error) {
	files, err := composeFiles(f)
	if err != nil {
		return "", err
	}
	if len(files) == 1 {
		return files[0], nil
	}
	svcName := composeServiceName(f)
	carrying := composeFilesWhere(files, svcName, has)
	switch len(carrying) {
	case 1:
		return carrying[0], nil
	case 0:
		return "", fmt.Errorf("finding %s: none of the %d Compose files of this project sets it on "+
			"%s by itself, so there is no line to remove",
			f.ID, len(files), svcName)
	default:
		return "", fmt.Errorf("finding %s: %s all set it on %s, and removing it from one file would "+
			"leave it on through the others",
			f.ID, strings.Join(carrying, " and "), svcName)
	}
}

// riskyComposeFix is one Review action that edits the file carrying the setting.
func riskyComposeFix(f model.Finding, has func(compose.Service) bool, label, action, benefit, risk string,
	mutate func(d *compose.Doc, svc string) error) (Fix, error) {
	path, err := composeKeyTarget(f, has)
	if err != nil {
		return Fix{}, err
	}
	svc := f.Service
	return Fix{
		Label:          label,
		Kind:           model.RemediationReview,
		IndividualOnly: true,
		Actions: []Action{composeEdit(path, action, benefit,
			risk+" "+canRollBack+" "+recreateNote(svc), svc,
			func(d *compose.Doc) error { return mutate(d, svc) })},
	}, nil
}

func buildRemovePrivileged(f model.Finding) (Fix, error) {
	return riskyComposeFix(f, func(s compose.Service) bool { return s.Privileged },
		"Remove privileged mode from "+f.Service,
		"Delete `privileged: true`",
		"An attacker who takes over this container no longer controls the host. The container loses "+
			"access to the host's devices and most of root's powers.",
		"A service that needs the host's hardware or kernel (a VPN client, a hardware monitor, "+
			"Docker-in-Docker) fails to start or loses that function. Check its logs after you "+
			"recreate it. If it needs one specific capability, add only that one with cap_add.",
		func(d *compose.Doc, svc string) error { return d.RemoveKey(svc, "privileged") })
}

func buildRemoveCapability(f model.Finding) (Fix, error) {
	capability := f.Evidence["capability"]
	if capability == "" {
		return Fix{}, fmt.Errorf("finding %s does not name a capability; scan again before fixing", f.ID)
	}
	return riskyComposeFix(f, func(s compose.Service) bool {
		for _, c := range s.CapAdd {
			if strings.EqualFold(strings.TrimPrefix(strings.ToUpper(c), "CAP_"), strings.TrimPrefix(strings.ToUpper(capability), "CAP_")) {
				return true
			}
		}
		return false
	},
		"Drop "+capability+" from "+f.Service,
		"Remove "+capability+" from cap_add",
		"An attacker in this container can no longer use "+capability+" to break out of it.",
		"Some services need such a capability: NET_ADMIN for a VPN or a firewall, SYS_ADMIN for FUSE "+
			"mounts, SYS_PTRACE for a debugger. If this one needs "+capability+", part of it "+
			"stops working once it is recreated.",
		func(d *compose.Doc, svc string) error { return d.RemoveCapAdd(svc, capability) })
}

func buildRemoveHostNetwork(f model.Finding) (Fix, error) {
	return riskyComposeFix(f, func(s compose.Service) bool { return s.NetworkMode == "host" },
		"Take "+f.Service+" off the host's network",
		"Delete `network_mode: host`",
		"The container can no longer open ports on the host or connect to services that listen only "+
			"on 127.0.0.1.",
		"Nothing outside the container can reach the service until you publish its port under "+
			"`ports:`. Hostveil cannot tell which port that is. Services that find devices on your "+
			"network by themselves (Home Assistant, Plex, Jellyfin with DLNA) lose that ability.",
		func(d *compose.Doc, svc string) error { return d.RemoveKey(svc, "network_mode") })
}

func buildRemoveHostPid(f model.Finding) (Fix, error) {
	return riskyComposeFix(f, func(s compose.Service) bool { return s.Pid == "host" },
		"Stop sharing the host's processes with "+f.Service,
		"Delete `pid: host`",
		"The container can no longer see the host's processes, read passwords from them or stop them.",
		"A monitoring tool that uses this (node-exporter, netdata, a security scanner) still starts, "+
			"but only sees its own container.",
		func(d *compose.Doc, svc string) error { return d.RemoveKey(svc, "pid") })
}

func buildRemoveHostIpc(f model.Finding) (Fix, error) {
	return riskyComposeFix(f, func(s compose.Service) bool { return s.Ipc == "host" },
		"Stop sharing the host's memory with "+f.Service,
		"Delete `ipc: host`",
		"The container can no longer read or change shared memory that belongs to the host or to "+
			"other containers.",
		"If the service shares memory with a program on the host, that stops working. To share with "+
			"one other container, use `ipc: \"service:NAME\"`.",
		func(d *compose.Doc, svc string) error { return d.RemoveKey(svc, "ipc") })
}

func buildRemoveHostUserns(f model.Finding) (Fix, error) {
	return riskyComposeFix(f, func(s compose.Service) bool { return strings.EqualFold(strings.TrimSpace(s.UsernsMode), "host") },
		"Turn on user-namespace remapping for "+f.Service,
		"Delete `userns_mode: host`",
		"Root in this container is an ordinary user on the host again, so an attacker who breaks out "+
			"is not root there.",
		"The container can no longer write to files on mounted host directories that belong to root, "+
			"and may not be able to read them. A database or another service that keeps its data "+
			"there may not start.",
		func(d *compose.Doc, svc string) error { return d.RemoveKey(svc, "userns_mode") })
}

func hasSecurityOpt(opt string) func(compose.Service) bool {
	want := strings.ReplaceAll(strings.ToLower(strings.ReplaceAll(opt, " ", "")), "=", ":")
	return func(s compose.Service) bool {
		for _, o := range s.SecurityOpt {
			if strings.ReplaceAll(strings.ToLower(strings.ReplaceAll(o, " ", "")), "=", ":") == want {
				return true
			}
		}
		return false
	}
}

func buildRemoveSeccompUnconfined(f model.Finding) (Fix, error) {
	return riskyComposeFix(f, hasSecurityOpt("seccomp:unconfined"),
		"Turn the seccomp filter back on for "+f.Service,
		"Remove `seccomp:unconfined` from security_opt",
		"Docker blocks system calls that containers rarely need, which leaves fewer ways to break "+
			"out.",
		"Someone probably turned the filter off because the application needs a blocked system call, "+
			"for example for a browser sandbox or a FUSE mount. The application now gets an EPERM "+
			"error for that call. If it needs the call, use a profile that allows only that one.",
		func(d *compose.Doc, svc string) error { return d.RemoveSecurityOpt(svc, "seccomp:unconfined") })
}

func buildRemoveAppArmorUnconfined(f model.Finding) (Fix, error) {
	return riskyComposeFix(f, hasSecurityOpt("apparmor:unconfined"),
		"Turn the AppArmor profile back on for "+f.Service,
		"Remove `apparmor:unconfined` from security_opt",
		"Docker's AppArmor profile again limits which files and kernel features the container can "+
			"use.",
		"If the service mounts filesystems or writes to /proc or /sys, the default profile blocks "+
			"that part.",
		func(d *compose.Doc, svc string) error { return d.RemoveSecurityOpt(svc, "apparmor:unconfined") })
}

func hasVolume(source string, writable bool) func(compose.Service) bool {
	want := compose.HostPath(source)
	return func(s compose.Service) bool {
		for _, v := range s.Volumes {
			if want != "" && compose.HostPath(v.Source) == want && (!writable || !v.ReadOnly) {
				return true
			}
		}
		return false
	}
}

func buildRemoveDockerSocket(f model.Finding) (Fix, error) {
	mount := f.Evidence["mount"]
	if mount == "" {
		return Fix{}, fmt.Errorf("finding %s does not name a mount; scan again before fixing", f.ID)
	}
	return riskyComposeFix(f, hasVolume(mount, false),
		"Remove the Docker socket from "+f.Service,
		"Remove the "+mount+" volume",
		"The container can no longer control Docker, which is the same as root on this host. An "+
			"attacker who takes over the service does not get the host with it.",
		"Tools that manage Docker, such as Portainer, Watchtower or Traefik with its Docker "+
			"provider, stop working without the socket. If this is one of them, use a socket proxy "+
			"that allows only the calls it needs.",
		func(d *compose.Doc, svc string) error { return d.RemoveVolume(svc, mount) })
}

func buildMountReadOnly(f model.Finding) (Fix, error) {
	mount := f.Evidence["mount"]
	if mount == "" {
		return Fix{}, fmt.Errorf("finding %s does not name a mount; scan again before fixing", f.ID)
	}
	return riskyComposeFix(f, hasVolume(mount, true),
		"Mount "+mount+" read-only in "+f.Service,
		"Add `:ro` to the "+mount+" mount",
		"An attacker in this container can still read "+mount+", but can no longer add SSH keys, "+
			"cron jobs or other files there to keep access to the host.",
		"If the service writes to that directory, for example to restore a backup, those writes fail.",
		func(d *compose.Doc, svc string) error { return d.SetVolumeReadOnly(svc, mount) })
}

// readOnlyTmpfs are the paths nearly every image writes at runtime.
var readOnlyTmpfs = []string{"/tmp", "/run"}

func buildReadOnlyRootfs(f model.Finding) (Fix, error) {
	path, err := composeScalarTarget(f)
	if err != nil {
		return Fix{}, err
	}
	svc := f.Service
	return Fix{
		Label:          "Make " + svc + "'s filesystem read-only",
		Kind:           model.RemediationReview,
		IndividualOnly: true,
		Actions: []Action{composeEdit(path,
			"Set read_only: true with tmpfs at "+strings.Join(readOnlyTmpfs, " and "),
			"An attacker in the container can no longer change its programs. Anything left in the "+
				"tmpfs directories is gone after a restart.",
			"Many images also write somewhere else than "+strings.Join(readOnlyTmpfs, " and ")+", "+
				"for example to a cache, a PID file or a log. They then fail to start, or fail "+
				"later. Watch the logs after you recreate the container, and add a tmpfs or a volume "+
				"for each directory it complains about. "+canRollBack+" "+recreateNote(svc),
			svc,
			func(d *compose.Doc) error { return d.SetReadOnlyRootfs(svc, readOnlyTmpfs) })},
	}, nil
}

// nonRootUsers are the alternatives for ds009. Hostveil cannot see what UID an
// image supports, so these are the two common conventions, the more likely first.
var nonRootUsers = []struct{ value, why string }{
	{"1000:1000", "the first regular user, which most images that run without root expect"},
	{"65534:65534", "nobody, for a service that does not need to own any files"},
}

func buildRunAsNonRoot(f model.Finding) (Fix, error) {
	path, err := composeScalarTarget(f)
	if err != nil {
		return Fix{}, err
	}
	svc := f.Service
	warning := "Some images start as root and then switch to another user themselves, such as " +
		"postgres and nginx. They fail to start when you set a user. Files already on a volume keep " +
		"their old owner, so the service may not be able to use them. Check the image's " +
		"documentation for the user ID it expects. " + canRollBack + " " + recreateNote(svc)
	benefit := "An attacker who breaks out of this container is an ordinary user on the host and not " +
		"root."
	actions := make([]Action, 0, len(nonRootUsers))
	for _, u := range nonRootUsers {
		actions = append(actions, composeEdit(path,
			fmt.Sprintf("Run %s as %s, %s", svc, u.value, u.why), benefit, warning, svc,
			func(d *compose.Doc) error { return d.SetScalar(svc, "user", u.value) }))
	}
	return Fix{
		Label:          "Run " + svc + " as a non-root user",
		Kind:           model.RemediationReview,
		IndividualOnly: true,
		Actions:        actions,
	}, nil
}
