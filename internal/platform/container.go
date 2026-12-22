package platform

import (
	"os"
	"strings"
)

// AssumeHostEnv makes Hostveil treat this filesystem as a host even when it is a
// container. It is for a disposable container used as a host filesystem, as in
// .github/workflows/e2e.yml.
const AssumeHostEnv = "HOSTVEIL_ASSUME_HOST"

// ContainerRuntime reports whether this process is running inside a container,
// and names the evidence when it is. Two domains depend on it:
//
// - The firewall domain would find no front-end and report the host as
// unprotected, because the packet filter belongs to the host and cannot be seen
// from inside.
// - The sysctl domain reads the host kernel's values for knobs that are not
// namespaced, and a drop-in written inside the container cannot change them.
func ContainerRuntime() (bool, string) {
	if os.Getenv(AssumeHostEnv) != "" {
		return false, ""
	}
	return containerRuntime(readContainerEvidence())
}

// ContainerEvidence is what the filesystem says about being a container. It is a
// value so the rule below can be tested for every runtime.
type ContainerEvidence struct {
	// DockerEnv is whether /.dockerenv exists.
	DockerEnv bool
	// ContainerEnv is whether /run/.containerenv exists, which Podman and Buildah
	// write.
	ContainerEnv bool
	// InitEnviron is /proc/1/environ verbatim, NUL-separated. systemd-nspawn,
	// Podman and LXC set container=<name> for pid 1.
	InitEnviron string
	// InitCgroup is /proc/1/cgroup verbatim. On cgroup v2 it usually does not
	// name the runtime, so it is checked last.
	InitCgroup string
}

// cgroupMarkers are runtime names that appear in pid 1's cgroup path only inside
// a container. A plain "container" would also match a host that runs containers.
var cgroupMarkers = []string{"/docker/", "/docker-", "/lxc/", "/kubepods", "containerd.service/"}

func containerRuntime(e ContainerEvidence) (bool, string) {
	switch {
	case e.DockerEnv:
		return true, "this is a container (/.dockerenv)"
	case e.ContainerEnv:
		return true, "this is a container (/run/.containerenv)"
	}
	for _, kv := range strings.Split(e.InitEnviron, "\x00") {
		if name, ok := strings.CutPrefix(kv, "container="); ok && name != "" {
			return true, "this is a " + name + " container"
		}
	}
	for _, m := range cgroupMarkers {
		if strings.Contains(e.InitCgroup, m) {
			return true, "this is a container (pid 1 is in " + strings.Trim(m, "/") + "'s cgroup)"
		}
	}
	return false, ""
}

// readContainerEvidence collects the observations. Every read is best-effort:
// /proc/1 is unreadable in a user namespace that does not own pid 1.
func readContainerEvidence() ContainerEvidence {
	e := ContainerEvidence{}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		e.DockerEnv = true
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		e.ContainerEnv = true
	}
	if b, err := os.ReadFile("/proc/1/environ"); err == nil {
		e.InitEnviron = string(b)
	}
	if b, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		e.InitCgroup = string(b)
	}
	return e
}
