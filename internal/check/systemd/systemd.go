// Package systemd audits the sandboxing of the services an operator installed.
// `systemctl show` reports each property after the unit file, its drop-ins and the
// defaults are merged, so the values are the ones the service runs with.
//
// Only units under /etc/systemd/system and /usr/local/lib/systemd/system are
// audited. A distribution maintains the hardening of its own units, and findings
// about them would bury the operator's services.
package systemd

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// operatorUnitDirs hold unit files a person installed. /run is absent because its
// units are generated at boot.
var operatorUnitDirs = []string{
	"/etc/systemd/system/",
	"/usr/local/lib/systemd/system/",
}

// showProperties are the unit properties this domain reads, all in one call.
var showProperties = []string{
	"Id",
	"LoadState",
	"FragmentPath",
	"User",
	"NoNewPrivileges",
	"ProtectSystem",
	"ProtectHome",
	"PrivateTmp",
	"PrivateDevices",
	"ProtectKernelTunables",
	"ProtectKernelModules",
	"ProtectControlGroups",
	"ProtectKernelLogs",
	"ProtectClock",
	"RestrictSUIDSGID",
	"RestrictNamespaces",
	"LockPersonality",
	"MemoryDenyWriteExecute",
	// The fix's drop-in competes with these on file name; see dropInPath.
	"DropInPaths",
}

// Checker reports services running with systemd's protections switched off.
type Checker struct {
	// UnitFileDirs are read for unit files systemd has not loaded; nil reads
	// none.
	UnitFileDirs []string
	// UnitDirs are the fragment path prefixes counted as operator installed.
	UnitDirs []string
}

// New returns a systemd service-hardening checker.
func New() *Checker { return &Checker{UnitDirs: operatorUnitDirs, UnitFileDirs: operatorUnitDirs} }

// Source identifies the systemd domain.
func (*Checker) Source() model.Source { return model.SourceSystemd }

// Available requires systemd to be the service manager and to answer. systemctl
// is also installed on hosts booted with something else, where it lists no units
// and the domain would score 100.
func (c *Checker) Available(ctx context.Context, env platform.Env) (bool, string) {
	if env.ServiceManager != platform.SMSystemd {
		return false, "this host does not use systemd, so there are no systemd services to check"
	}
	if !platform.Has(env.Runner, "systemctl") {
		return false, "systemctl is not installed; services were not checked"
	}
	if _, err := env.Runner.Run(ctx, "systemctl", "show", "--property=Version"); err != nil {
		return false, "systemd did not answer; services were not checked"
	}
	return true, ""
}

// Check reads every loaded service unit and reports the operator-installed
// ones running without systemd's protections.
func (c *Checker) Check(ctx context.Context, env platform.Env) ([]model.Finding, error) {
	props := "--property=" + strings.Join(showProperties, ",")
	out, err := env.Runner.Run(ctx, "systemctl", "show", "*.service", props)
	if err != nil {
		return nil, fmt.Errorf("cannot list systemd services: %w", err)
	}
	units := parseUnits(string(out))

	// `show '*.service'` matches only units in memory, and systemd unloads one
	// that nothing references or runs. Asking for a unit by name loads it.
	var partial error
	if missing := unlisted(c.UnitFileDirs, units); len(missing) > 0 {
		more, err := env.Runner.Run(ctx, "systemctl", append(append([]string{"show"}, missing...), props)...)
		if err != nil {
			partial = &check.PartialError{
				Reason: fmt.Sprintf("cannot read %d unit file(s) that systemd has not loaded; they "+
					"were not checked: %v", len(missing), err),
			}
		} else {
			units = append(units, parseUnits(string(more))...)
		}
	}

	var findings []model.Finding
	for _, u := range units {
		if !c.operatorInstalled(u) {
			continue
		}
		for _, r := range rules {
			if !r.flagged(u) {
				continue
			}
			findings = append(findings, r.finding(u))
		}
	}
	return findings, partial
}

// unlisted returns the *.service files in dirs that units does not name. Templates
// (foo@.service) are skipped: only their instances run, and those are loaded.
func unlisted(dirs []string, units []unit) []string {
	seen := map[string]bool{}
	for _, u := range units {
		seen[u.ID] = true
	}
	var out []string
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".service") || strings.Contains(name, "@") || seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

// operatorInstalled reports whether a unit was loaded from one of UnitDirs.
func (c *Checker) operatorInstalled(u unit) bool {
	if u.LoadState != "loaded" || u.FragmentPath == "" {
		return false
	}
	for _, dir := range c.UnitDirs {
		if strings.HasPrefix(u.FragmentPath, dir) {
			return true
		}
	}
	return false
}

// unit is one service's effective configuration as systemd reports it.
type unit struct {
	ID                     string
	LoadState              string
	FragmentPath           string
	User                   string
	NoNewPrivileges        string
	ProtectSystem          string
	ProtectHome            string
	PrivateTmp             string
	PrivateDevices         string
	ProtectKernelTunables  string
	ProtectKernelModules   string
	ProtectControlGroups   string
	ProtectKernelLogs      string
	ProtectClock           string
	RestrictSUIDSGID       string
	RestrictNamespaces     string
	LockPersonality        string
	MemoryDenyWriteExecute string
	// DropInPaths is space-separated and covers /etc, /run and /usr/lib.
	DropInPaths string
}

// root reports whether the service runs as root, which an unset User means.
// systemd prints a numeric User= as it is written.
func (u unit) root() bool { return u.User == "" || u.User == "root" || u.User == "0" }

// parseUnits splits `systemctl show` output into one record per unit. Records are
// separated by a blank line, and systemd prints the properties in its own order.
func parseUnits(out string) []unit {
	var units []unit
	cur := map[string]string{}
	flush := func() {
		if len(cur) == 0 {
			return
		}
		units = append(units, unit{
			ID:                     cur["Id"],
			LoadState:              cur["LoadState"],
			FragmentPath:           cur["FragmentPath"],
			User:                   cur["User"],
			NoNewPrivileges:        cur["NoNewPrivileges"],
			ProtectSystem:          cur["ProtectSystem"],
			ProtectHome:            cur["ProtectHome"],
			PrivateTmp:             cur["PrivateTmp"],
			PrivateDevices:         cur["PrivateDevices"],
			ProtectKernelTunables:  cur["ProtectKernelTunables"],
			ProtectKernelModules:   cur["ProtectKernelModules"],
			ProtectControlGroups:   cur["ProtectControlGroups"],
			ProtectKernelLogs:      cur["ProtectKernelLogs"],
			ProtectClock:           cur["ProtectClock"],
			RestrictSUIDSGID:       cur["RestrictSUIDSGID"],
			RestrictNamespaces:     cur["RestrictNamespaces"],
			LockPersonality:        cur["LockPersonality"],
			MemoryDenyWriteExecute: cur["MemoryDenyWriteExecute"],
			DropInPaths:            cur["DropInPaths"],
		})
		cur = map[string]string{}
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			cur[k] = v
		}
	}
	flush()
	return units
}
