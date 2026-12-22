package platform

import (
	"bufio"
	"context"
	"io"
	"os"
	"runtime"
	"strings"
)

// PackageManager identifies the host's package manager.
type PackageManager string

const (
	PMApt     PackageManager = "apt"
	PMDnf     PackageManager = "dnf"
	PMApk     PackageManager = "apk"
	PMPacman  PackageManager = "pacman"
	PMUnknown PackageManager = ""
)

// ServiceManager identifies the host's init system.
type ServiceManager string

const (
	SMSystemd ServiceManager = "systemd"
	SMOpenRC  ServiceManager = "openrc"
	SMUnknown ServiceManager = ""
)

// Env is the detected host environment passed to every checker. It
// carries the CommandRunner so checkers never construct their own.
type Env struct {
	DistroID       string // /etc/os-release ID, e.g. "debian", "fedora"
	PackageManager PackageManager
	ServiceManager ServiceManager
	Hostname       string
	Runner         CommandRunner
}

// AuditableOS reports whether the checkers can draw conclusions about this host,
// and why not when they cannot. Hostveil also builds for darwin, where the
// firewall front-ends, /etc/shadow, the 1000+ uid range and /etc/nginx are all
// missing. A checker that reads those has to ask here first, or it would report
// their absence as a finding or as a clean result.
func AuditableOS() (bool, string) { return auditableOS(runtime.GOOS) }

// auditableOS is the rule, taking the operating system as an argument so tests
// can cover platforms the build is not running on.
func auditableOS(goos string) (bool, string) {
	if goos == "linux" {
		return true, ""
	}
	return false, "Hostveil audits Linux hosts; this is " + goos
}

// Detect probes the host once and returns its environment. Fields it cannot
// determine are left empty, so an unrecognized distro degrades the scan.
func Detect(ctx context.Context, r CommandRunner) Env {
	env := Env{Runner: r}
	env.DistroID = readOSReleaseID()
	env.PackageManager = detectPackageManager(r)
	env.ServiceManager = detectServiceManager(r)
	if h, err := os.Hostname(); err == nil {
		env.Hostname = h
	}
	return env
}

// osReleasePath is a variable so tests can point it at a fixture.
var osReleasePath = "/etc/os-release"

func readOSReleaseID() string {
	f, err := os.Open(osReleasePath)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	return parseOSReleaseID(f)
}

// parseOSReleaseID pulls ID= out of an os-release file. ID_LIKE= is a different
// key and must not match, or Ubuntu would read as Debian. Values may be bare,
// single-quoted or double-quoted.
func parseOSReleaseID(r io.Reader) string {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if v, ok := strings.CutPrefix(line, "ID="); ok {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}

func detectPackageManager(r CommandRunner) PackageManager {
	switch {
	case Has(r, "apt-get"):
		return PMApt
	case Has(r, "dnf"):
		return PMDnf
	case Has(r, "apk"):
		return PMApk
	case Has(r, "pacman"):
		return PMPacman
	default:
		return PMUnknown
	}
}

// systemdRunDir exists only when systemd is the running init. A container image
// can carry systemctl without it.
var systemdRunDir = "/run/systemd/system"

func detectServiceManager(r CommandRunner) ServiceManager {
	if _, err := os.Stat(systemdRunDir); err == nil {
		return SMSystemd
	}
	if Has(r, "systemctl") {
		return SMSystemd
	}
	if Has(r, "rc-service") {
		return SMOpenRC
	}
	return SMUnknown
}
