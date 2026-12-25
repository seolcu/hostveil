package compose

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/compose"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

type quadletUnit struct {
	Path    string
	Service compose.Service
}

// defaultQuadletDirs are the directories Podman reads units from; home directories
// are globs.
var defaultQuadletDirs = []string{
	"/etc/containers/systemd",
	"/root/.config/containers/systemd",
	"/home/*/.config/containers/systemd",
}

// discoverQuadlets returns the units under dirs and the paths it could not read.
func discoverQuadlets(dirs []string) (out []quadletUnit, unread []string) {
	for _, dir := range dirs {
		paths, blocked := check.Glob(filepath.Join(dir, "*.container"))
		unread = append(unread, blocked...)
		for _, p := range paths {
			if fi, err := os.Stat(p); err == nil && fi.IsDir() {
				continue
			}
			data, err := platform.ReadFileBounded(p, 1<<20)
			if err != nil {
				if !check.Absent(err) {
					unread = append(unread, p)
				}
				continue
			}
			// Podman reads web.container.d/*.conf after web.container.
			dropIns, blocked := check.Glob(filepath.Join(p+".d", "*.conf"))
			unread = append(unread, blocked...)
			for _, d := range dropIns {
				more, err := platform.ReadFileBounded(d, 1<<20)
				if err != nil {
					if !check.Absent(err) {
						unread = append(unread, d)
					}
					continue
				}
				data = append(append(data, '\n'), more...)
			}
			name := strings.TrimSuffix(filepath.Base(p), ".container")
			out = append(out, quadletUnit{
				Path:    p,
				Service: parseQuadlet(name, data),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, unread
}

// parseQuadlet maps a Podman Quadlet .container INI unit into a compose.Service
// so the existing container security rules apply uniformly.
func parseQuadlet(name string, data []byte) compose.Service {
	svc := compose.Service{
		Name:        name,
		Environment: compose.Environment{},
	}
	section := ""
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch section {
		case "service":
			if strings.EqualFold(key, "Restart") && val != "" && !strings.EqualFold(val, "no") {
				svc.Restart = val
			}
		case "container":
			applyQuadletKey(&svc, key, val)
		}
	}
	return svc
}

func applyQuadletKey(svc *compose.Service, key, val string) {
	switch strings.ToLower(key) {
	case "image":
		svc.Image = val
	case "network":
		if strings.EqualFold(val, "host") {
			svc.NetworkMode = "host"
		}
	case "userns":
		svc.UsernsMode = val
	case "healthcmd":
		// "none" turns the image's healthcheck off, which Healthcheck.Disabled reads.
		if val != "" {
			svc.Healthcheck = &compose.Healthcheck{Test: compose.StringOrList{val}}
		}
	case "memory":
		svc.MemLimit = val
	case "seccompprofile":
		svc.SecurityOpt = append(svc.SecurityOpt, "seccomp="+val)
	case "user":
		svc.User = val
	case "readonly":
		if isTruthy(val) {
			svc.ReadOnly = true
		}
	case "nonewprivileges":
		if isTruthy(val) {
			svc.SecurityOpt = append(svc.SecurityOpt, "no-new-privileges:true")
		}
	case "addcapability":
		svc.CapAdd = append(svc.CapAdd, strings.Fields(val)...)
	case "publishport":
		if p, ok := parseQuadletPort(val); ok {
			svc.Ports = append(svc.Ports, p)
		}
	case "volume":
		if v, ok := parseQuadletVolume(val); ok {
			svc.Volumes = append(svc.Volumes, v)
		}
	case "environment":
		if k, v, ok := strings.Cut(val, "="); ok {
			svc.Environment[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	case "podmanargs":
		for _, arg := range strings.Fields(val) {
			switch arg {
			case "--privileged", "--privileged=true":
				svc.Privileged = true
			case "--network=host", "--net=host":
				svc.NetworkMode = "host"
			case "--pid=host":
				svc.Pid = "host"
			case "--ipc=host":
				svc.Ipc = "host"
			case "--userns=host":
				svc.UsernsMode = "host"
			}
		}
	}
}

func isTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func parseQuadletPort(spec string) (compose.Port, bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return compose.Port{}, false
	}
	proto := "tcp"
	if base, p, ok := strings.Cut(spec, "/"); ok {
		spec = base
		proto = p
	}
	// The colons of a bracketed IPv6 address are part of the first field.
	ipv6 := ""
	if strings.HasPrefix(spec, "[") {
		addr, rest, ok := strings.Cut(spec[1:], "]")
		if !ok {
			return compose.Port{}, false
		}
		ipv6, spec = addr, rest
	}
	parts := strings.Split(spec, ":")
	if ipv6 != "" {
		parts[0] = ipv6
	}
	switch len(parts) {
	case 2:
		if ipv6 != "" {
			return compose.Port{}, false
		}
		return compose.Port{
			HostPort:      parts[0],
			ContainerPort: parts[1],
			Protocol:      proto,
			Published:     true,
		}, true
	case 3:
		return compose.Port{
			HostIP:        parts[0],
			HostPort:      parts[1],
			ContainerPort: parts[2],
			Protocol:      proto,
			Published:     true,
		}, true
	default:
		return compose.Port{}, false
	}
}

func parseQuadletVolume(spec string) (compose.Volume, bool) {
	parts := strings.Split(spec, ":")
	if len(parts) < 2 {
		return compose.Volume{}, false
	}
	src := strings.TrimSpace(parts[0])
	dst := strings.TrimSpace(parts[1])
	ro := false
	if len(parts) >= 3 {
		for _, opt := range strings.Split(parts[2], ",") {
			if strings.TrimSpace(opt) == "ro" {
				ro = true
			}
		}
	}
	return compose.Volume{
		Source:   src,
		Target:   dst,
		Bind:     strings.HasPrefix(src, "/") || strings.HasPrefix(src, "."),
		ReadOnly: ro,
	}, true
}

func auditQuadlet(q quadletUnit) []model.Finding {
	var out []model.Finding
	for _, r := range runtimeOnlyRules {
		fnd, ok := r(q.Service)
		if !ok {
			continue
		}
		fnd.Remediation = model.RemediationManual
		fnd.WhyNoFix = "This container is defined in a Podman Quadlet unit file, which Hostveil does " +
			"not edit."
		fnd.Evidence = mergeMeta(fnd.Evidence, map[string]string{
			"quadlet": q.Path,
		})
		out = append(out, fnd)
	}
	return out
}
