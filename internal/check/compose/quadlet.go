package compose

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/seolcu/hostveil/internal/compose"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

type quadletUnit struct {
	Name    string
	Path    string
	Service compose.Service
}

func defaultQuadletDirs() []string {
	dirs := []string{
		"/etc/containers/systemd",
		"/root/.config/containers/systemd",
	}
	if matches, err := filepath.Glob("/home/*/.config/containers/systemd"); err == nil {
		sort.Strings(matches)
		dirs = append(dirs, matches...)
	}
	return dirs
}

func discoverQuadlets(dirs []string) []quadletUnit {
	var out []quadletUnit
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".container") {
				continue
			}
			p := filepath.Join(dir, e.Name())
			data, err := platform.ReadFileBounded(p, 1<<20)
			if err != nil {
				continue
			}
			name := strings.TrimSuffix(e.Name(), ".container")
			out = append(out, quadletUnit{
				Name:    name,
				Path:    p,
				Service: parseQuadlet(name, data),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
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
	parts := strings.Split(spec, ":")
	switch len(parts) {
	case 2:
		return compose.Port{
			HostPort:      parts[0],
			ContainerPort: parts[1],
			Protocol:      proto,
			Published:     true,
		}, true
	case 3:
		return compose.Port{
			HostIP:        strings.Trim(parts[0], "[]"),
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
		fnd.WhyNoFix = "This container is defined in a Podman Quadlet unit file, which Hostveil does not edit automatically."
		fnd.Evidence = mergeMeta(fnd.Evidence, map[string]string{
			"quadlet": q.Path,
		})
		out = append(out, fnd)
	}
	return out
}
