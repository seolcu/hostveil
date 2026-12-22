package compose

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/seolcu/hostveil/internal/platform"
)

// composeProjectLabel is set by Docker Compose on every container it creates.
const composeProjectLabel = "com.docker.compose.project"

// Container is a running container that no compose file describes, normalized
// into the Service shape the compose rules audit. It has no file to edit, so
// callers must not offer a file-editing fix for it.
type Container struct {
	// Name is the container name without Docker's leading slash.
	Name    string
	Service Service
}

// DiscoverContainers returns running containers that Docker Compose did not
// create, such as one started by `docker run --privileged`. `docker compose ls`
// does not report them.
func DiscoverContainers(ctx context.Context, r platform.CommandRunner) ([]Container, error) {
	out, err := r.Run(ctx, "docker", "ps", "--quiet", "--no-trunc")
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	ids := strings.Fields(string(out))
	if len(ids) == 0 {
		return nil, nil
	}

	raw, err := r.Run(ctx, "docker", append([]string{"inspect"}, ids...)...)
	if err != nil {
		return nil, fmt.Errorf("inspect containers: %w", err)
	}
	return parseInspect(raw)
}

// dockerContainer is the subset of `docker inspect` output the rules need.
type dockerContainer struct {
	Name   string `json:"Name"`
	Config struct {
		Image       string            `json:"Image"`
		User        string            `json:"User"`
		Labels      map[string]string `json:"Labels"`
		Healthcheck *struct {
			Test []string `json:"Test"`
		} `json:"Healthcheck"`
	} `json:"Config"`
	HostConfig struct {
		Privileged     bool                `json:"Privileged"`
		NetworkMode    string              `json:"NetworkMode"`
		PidMode        string              `json:"PidMode"`
		IpcMode        string              `json:"IpcMode"`
		UsernsMode     string              `json:"UsernsMode"`
		ReadonlyRootfs bool                `json:"ReadonlyRootfs"`
		CapAdd         []string            `json:"CapAdd"`
		SecurityOpt    []string            `json:"SecurityOpt"`
		Binds          []string            `json:"Binds"`
		Memory         int64               `json:"Memory"`
		PortBindings   map[string][]hostIP `json:"PortBindings"`
		RestartPolicy  struct {
			Name string `json:"Name"`
		} `json:"RestartPolicy"`
	} `json:"HostConfig"`
	Mounts []dockerMount `json:"Mounts"`
}

type dockerMount struct {
	Type        string `json:"Type"`
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
	RW          bool   `json:"RW"`
}

type hostIP struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

func parseInspect(raw []byte) ([]Container, error) {
	var entries []dockerContainer
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("parse docker inspect: %w", err)
	}
	var out []Container
	for _, e := range entries {
		if e.Config.Labels[composeProjectLabel] != "" {
			continue // already audited through its compose file
		}
		name := strings.TrimPrefix(e.Name, "/")
		if name == "" {
			continue
		}
		out = append(out, Container{Name: name, Service: e.toService(name)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// toService maps the daemon's record of a container onto the Service fields the
// rules read. Fields with no runtime equivalent are left zero, and the checker
// skips the rules that depend on them.
func (e dockerContainer) toService(name string) Service {
	s := Service{
		Name:        name,
		Image:       e.Config.Image,
		Privileged:  e.HostConfig.Privileged,
		NetworkMode: e.HostConfig.NetworkMode,
		Pid:         e.HostConfig.PidMode,
		Ipc:         e.HostConfig.IpcMode,
		UsernsMode:  e.HostConfig.UsernsMode,
		ReadOnly:    e.HostConfig.ReadonlyRootfs,
		User:        e.Config.User,
		Restart:     e.HostConfig.RestartPolicy.Name,
		CapAdd:      e.HostConfig.CapAdd,
		SecurityOpt: e.HostConfig.SecurityOpt,
		Ports:       inspectPorts(e.HostConfig.PortBindings),
		Volumes:     inspectVolumes(e.HostConfig.Binds, e.Mounts),
	}
	// "No restart policy" is the empty string on older daemons and "no" on newer
	// ones. The rule treats both as unset.
	if e.Config.Healthcheck != nil && len(e.Config.Healthcheck.Test) > 0 &&
		!strings.EqualFold(strings.TrimSpace(e.Config.Healthcheck.Test[0]), "NONE") {
		s.Healthcheck = &Healthcheck{Test: e.Config.Healthcheck.Test}
	}
	if e.HostConfig.Memory > 0 {
		s.MemLimit = fmt.Sprintf("%d", e.HostConfig.Memory)
	}
	return s
}

// inspectPorts converts PortBindings ("6379/tcp" -> [{HostIp, HostPort}]) into
// the normalized Port list. A container port with no host port is not published.
func inspectPorts(bindings map[string][]hostIP) []Port {
	var ports []Port
	for spec, binds := range bindings {
		containerPort, proto, _ := strings.Cut(spec, "/")
		for _, b := range binds {
			if b.HostPort == "" {
				continue
			}
			ports = append(ports, Port{
				HostIP:        b.HostIP,
				HostPort:      b.HostPort,
				ContainerPort: containerPort,
				Protocol:      proto,
				Published:     true,
			})
		}
	}
	// Map order is random and these ports reach a finding's evidence, where a
	// different order would show up as a change between scans.
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].HostPort != ports[j].HostPort {
			return ports[i].HostPort < ports[j].HostPort
		}
		return ports[i].HostIP < ports[j].HostIP
	})
	return ports
}

// inspectVolumes converts HostConfig.Binds ("/src:/dst:ro") and the top-level
// Mounts (from `--mount type=bind,...`) into the normalized Volume list. Docker
// can report one mount in both.
func inspectVolumes(binds []string, mounts []dockerMount) []Volume {
	type mountKey struct{ src, dst string }
	cleanPath := func(p string) string {
		if p == "/" {
			return "/"
		}
		return strings.TrimSuffix(p, "/")
	}
	seen := map[mountKey]bool{}
	var vols []Volume
	for _, b := range binds {
		parts := strings.Split(b, ":")
		if len(parts) < 2 {
			continue
		}
		v := Volume{Source: parts[0], Target: parts[1]}
		// A source without a leading / is a named volume.
		v.Bind = strings.HasPrefix(v.Source, "/")
		for _, opt := range parts[2:] {
			for _, o := range strings.Split(opt, ",") {
				if o == "ro" || o == "rro" {
					v.ReadOnly = true
				}
			}
		}
		seen[mountKey{cleanPath(v.Source), cleanPath(v.Target)}] = true
		vols = append(vols, v)
	}
	for _, m := range mounts {
		if m.Type != "bind" || m.Source == "" || m.Destination == "" {
			continue
		}
		k := mountKey{cleanPath(m.Source), cleanPath(m.Destination)}
		if seen[k] {
			continue
		}
		seen[k] = true
		vols = append(vols, Volume{
			Source:   m.Source,
			Target:   m.Destination,
			ReadOnly: !m.RW,
			Bind:     true,
		})
	}
	return vols
}
