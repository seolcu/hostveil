package dockerd

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// info is the effective daemon state, as `docker info` reports it.
type info struct {
	noNewPrivileges bool
	usernsRemap     bool
	rootless        bool
	liveRestore     bool
	swarmActive     bool

	// opts is the raw SecurityOptions list, kept for evidence.
	opts []string
}

// securityOptions renders the daemon's security options for evidence, sorted.
func (i info) securityOptions() string {
	if len(i.opts) == 0 {
		return "none reported"
	}
	out := append([]string(nil), i.opts...)
	sort.Strings(out)
	return strings.Join(out, model.EvidenceSeparator)
}

// infoJSON is the part of `docker info` this domain needs.
type infoJSON struct {
	SecurityOptions    []string `json:"SecurityOptions"`
	LiveRestoreEnabled bool     `json:"LiveRestoreEnabled"`
	Swarm              struct {
		LocalNodeState string `json:"LocalNodeState"`
	} `json:"Swarm"`
}

// readInfo runs `docker info`. The shorter `--format json` needs Docker CLI 23 or
// later.
func readInfo(ctx context.Context, r platform.CommandRunner) (info, bool, string) {
	out, err := r.Run(ctx, "docker", "info", "--format", "{{json .}}")
	if err != nil {
		return info{}, false, "cannot read the daemon's effective configuration with `docker info`; its default hardening settings were not audited"
	}
	var d infoJSON
	if err := json.Unmarshal(out, &d); err != nil {
		return info{}, false, "the daemon's `docker info` output could not be parsed; its default hardening settings were not audited"
	}

	i := info{
		opts:        d.SecurityOptions,
		liveRestore: d.LiveRestoreEnabled,
		swarmActive: d.Swarm.LocalNodeState == "active",
	}
	// The daemon lists an option only when it is in force.
	for _, o := range d.SecurityOptions {
		switch name, _, _ := strings.Cut(o, ","); name {
		case "name=no-new-privileges":
			i.noNewPrivileges = true
		case "name=userns":
			i.usernsRemap = true
		case "name=rootless":
			i.rootless = true
		}
	}
	return i, true, ""
}
