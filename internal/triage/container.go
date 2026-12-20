package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/seolcu/hostveil/internal/platform"
)

const (
	// maxContainers bounds how many running containers we inspect, diff,
	// or collect logs from during one triage run.
	maxContainers = 30
	// maxContainerLogBytes bounds the log bytes kept per container so one
	// noisy service cannot blow up a triage bundle.
	maxContainerLogBytes = 4 << 20
)

// containerInfo is the subset of running-container state written to
// container-ps.tsv and container-inspect.json.
type containerInfo struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Image      string   `json:"image"`
	Status     string   `json:"status"`
	Ports      string   `json:"ports,omitempty"`
	Privileged bool     `json:"privileged,omitempty"`
	PidMode    string   `json:"pid_mode,omitempty"`
	NetMode    string   `json:"net_mode,omitempty"`
	Mounts     []string `json:"mounts,omitempty"`
}

var safeContainerName = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

func sanitizeContainerName(name string) string {
	s := strings.TrimPrefix(strings.TrimSpace(name), "/")
	s = safeContainerName.ReplaceAllString(s, "_")
	s = strings.Trim(s, "._-")
	if s == "" {
		return "container"
	}
	return s
}

// containerRuntime picks docker when reachable, falling back to podman.
// Returns "" when neither runtime is available on the host.
func (c *collector) containerRuntime(ctx context.Context) string {
	if ok, _ := platform.DockerReachable(ctx, c.opts.Runner); ok {
		return "docker"
	}
	if platform.Has(c.opts.Runner, "podman") {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if _, err := c.opts.Runner.Run(cctx, "podman", "ps", "-q"); err == nil {
			return "podman"
		}
	}
	return ""
}

// collectContainersVolatile captures running containers, their runtime
// security posture (privileged, host namespaces, sensitive mounts),
// filesystem layer diffs, and running processes inside each container.
// It returns the discovered container list so phase 3 can collect their logs.
func (c *collector) collectContainersVolatile(ctx context.Context, runtime string) []containerInfo {
	if runtime == "" {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := c.opts.Runner.Run(cctx, runtime, "ps", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}")
	a := Artifact{
		Name:   "container-ps",
		Path:   c.next("container-ps", "tsv"),
		Phase:  1,
		Kind:   "command",
		Argv:   []string{runtime, "ps", "--no-trunc", "--format", "{{.ID}}\\t{{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.Ports}}"},
		Source: runtime,
	}
	if err != nil {
		a.Error = err.Error()
		c.record(a, out)
		return nil
	}
	c.record(a, out)

	var containers []containerInfo
	for _, line := range lines(string(out)) {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 4 {
			continue
		}
		ci := containerInfo{
			ID:     strings.TrimSpace(f[0]),
			Name:   strings.TrimSpace(f[1]),
			Image:  strings.TrimSpace(f[2]),
			Status: strings.TrimSpace(f[3]),
		}
		if len(f) >= 5 {
			ci.Ports = strings.TrimSpace(f[4])
		}
		containers = append(containers, ci)
	}
	sort.Slice(containers, func(i, j int) bool {
		return containers[i].Name < containers[j].Name
	})
	if len(containers) > maxContainers {
		containers = containers[:maxContainers]
	}
	if len(containers) == 0 {
		return nil
	}

	c.collectContainerInspect(ctx, runtime, containers)
	c.collectContainerDiffs(ctx, runtime, containers)
	c.collectContainerTop(ctx, runtime, containers)
	return containers
}

func (c *collector) collectContainerInspect(ctx context.Context, runtime string, containers []containerInfo) {
	ids := make([]string, 0, len(containers))
	byID := make(map[string]*containerInfo, len(containers))
	for i := range containers {
		ids = append(ids, containers[i].ID)
		byID[containers[i].ID] = &containers[i]
	}
	argv := append([]string{"inspect"}, ids...)
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := c.opts.Runner.Run(cctx, runtime, argv...)
	a := Artifact{
		Name:   "container-inspect",
		Path:   c.next("container-inspect", "json"),
		Phase:  1,
		Kind:   "derived",
		Argv:   append([]string{runtime}, argv...),
		Source: runtime,
	}
	if err != nil {
		a.Error = err.Error()
		c.record(a, nil)
		return
	}
	var raw []struct {
		ID         string `json:"Id"`
		Name       string `json:"Name"`
		HostConfig struct {
			Privileged  bool   `json:"Privileged"`
			PidMode     string `json:"PidMode"`
			NetworkMode string `json:"NetworkMode"`
		} `json:"HostConfig"`
		Mounts []struct {
			Source      string `json:"Source"`
			Destination string `json:"Destination"`
			RW          bool   `json:"RW"`
		} `json:"Mounts"`
	}
	if jerr := json.Unmarshal(out, &raw); jerr != nil {
		a.Error = "parsing inspect json: " + jerr.Error()
		c.record(a, nil)
		return
	}
	for _, r := range raw {
		ci := byID[r.ID]
		if ci == nil {
			continue
		}
		ci.Privileged = r.HostConfig.Privileged
		ci.PidMode = r.HostConfig.PidMode
		ci.NetMode = r.HostConfig.NetworkMode
		for _, m := range r.Mounts {
			if m.Source == "" {
				continue
			}
			mode := "ro"
			if m.RW {
				mode = "rw"
			}
			ci.Mounts = append(ci.Mounts, fmt.Sprintf("%s:%s:%s", m.Source, m.Destination, mode))
		}
		sort.Strings(ci.Mounts)
	}
	summary, _ := json.MarshalIndent(containers, "", "  ")
	c.record(a, append(summary, '\n'))
}

func (c *collector) collectContainerDiffs(ctx context.Context, runtime string, containers []containerInfo) {
	var b strings.Builder
	a := Artifact{
		Name:   "container-diff",
		Path:   c.next("container-diff", "tsv"),
		Phase:  1,
		Kind:   "command",
		Argv:   []string{runtime, "diff", "<running containers>"},
		Source: runtime,
	}
	for _, ci := range containers {
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		out, err := c.opts.Runner.Run(cctx, runtime, "diff", ci.ID)
		cancel()
		if err != nil {
			continue
		}
		for _, line := range lines(string(out)) {
			line = strings.TrimSpace(line)
			if len(line) < 3 {
				continue
			}
			kind, path, ok := strings.Cut(line, " ")
			if !ok {
				continue
			}
			fmt.Fprintf(&b, "%s\t%s\t%s\n", ci.Name, strings.TrimSpace(kind), strings.TrimSpace(path))
		}
	}
	c.record(a, []byte(b.String()))
}

func (c *collector) collectContainerTop(ctx context.Context, runtime string, containers []containerInfo) {
	var b strings.Builder
	a := Artifact{
		Name:   "container-top",
		Path:   c.next("container-top", "tsv"),
		Phase:  1,
		Kind:   "command",
		Argv:   []string{runtime, "top", "<running containers>", "-eo", "pid,user:32,args"},
		Source: runtime,
	}
	for _, ci := range containers {
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		out, err := c.opts.Runner.Run(cctx, runtime, "top", ci.ID, "-eo", "pid,user:32,args")
		cancel()
		if err != nil {
			continue
		}
		// docker finds the PID column by its heading, so the headings stay
		// in the request and their line is dropped here.
		for i, line := range lines(string(out)) {
			f := strings.Fields(line)
			if len(f) < 3 || (i == 0 && f[0] == "PID") {
				continue
			}
			fmt.Fprintf(&b, "%s\t%s\t%s\t%s\n", ci.Name, f[0], f[1], strings.Join(f[2:], " "))
		}
	}
	c.record(a, []byte(b.String()))
}

// collectContainerLogs gathers bounded logs since the triage window for
// running containers, so containerized reverse proxies and web apps are
// analyzed alongside host web logs.
func (c *collector) collectContainerLogs(ctx context.Context, runtime string, containers []containerInfo) {
	if runtime == "" || len(containers) == 0 {
		return
	}
	sinceArg := c.since.UTC().Format(time.RFC3339)
	used := map[string]int{}
	for _, ci := range containers {
		safe := sanitizeContainerName(ci.Name)
		used[safe]++
		if used[safe] > 1 {
			safe = fmt.Sprintf("%s_%d", safe, used[safe])
		}
		a := Artifact{
			Name:   "container-log",
			Path:   fmt.Sprintf("artifacts/containers/%s.log", safe),
			Phase:  3,
			Kind:   "command",
			Argv:   []string{runtime, "logs", "--since", sinceArg, ci.Name},
			Source: "container:" + ci.Name,
		}
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		out, err := c.opts.Runner.Run(cctx, runtime, "logs", "--since", sinceArg, ci.ID)
		cancel()
		if err != nil {
			a.Error = err.Error()
		}
		if len(out) > maxContainerLogBytes {
			// Keep the most recent tail up to the cap, starting at a line boundary.
			tail := out[len(out)-maxContainerLogBytes:]
			if idx := strings.IndexByte(string(tail), '\n'); idx >= 0 && idx+1 < len(tail) {
				tail = tail[idx+1:]
			}
			out = tail
			if a.Error == "" {
				a.Error = fmt.Sprintf("truncated to last %d bytes", maxContainerLogBytes)
			}
		}
		c.record(a, out)
	}
}
