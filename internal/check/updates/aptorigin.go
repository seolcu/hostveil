package updates

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/seolcu/hostveil/internal/platform"
)

// This file finds the periodic option's effective value and the file that sets it.
// apt reads every file in /etc/apt/apt.conf.d in lexical order, then
// /etc/apt/apt.conf, and the last assignment wins. Some cloud images ship a
// 99-disable-auto-upgrades, so 20auto-upgrades alone does not answer either
// question.

const aptConfDir = "/etc/apt/apt.conf.d"

// periodicKey is the option that decides whether unattended upgrades run.
const periodicKey = "APT::Periodic::Unattended-Upgrade"

// aptEffective asks apt what the option resolves to over every fragment. ok is
// false when apt could not be asked, which differs from the option being unset.
func aptEffective(ctx context.Context, r platform.CommandRunner) (value string, set, ok bool) {
	if !platform.Has(r, "apt-config") {
		return "", false, false
	}
	out, err := r.Run(ctx, "apt-config", "dump", periodicKey)
	if err != nil {
		return "", false, false
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, periodicKey) {
			continue
		}
		if v, found := quoted(line); found {
			return v, true, true
		}
	}
	return "", false, true
}

// aptOrigin names the file whose assignment apt reads last, which is the file a fix
// has to edit. It returns "" when no fragment assigns the key.
func aptOrigin(dir string) string {
	var paths []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries { // ReadDir sorts by name, which is apt's order
		if e.IsDir() || !aptReadsFragment(e.Name()) {
			continue
		}
		paths = append(paths, filepath.Join(dir, e.Name()))
	}
	paths = append(paths, filepath.Join(filepath.Dir(dir), "apt.conf"))

	winner := ""
	for _, path := range paths {
		data, err := os.ReadFile(path) //nolint:gosec // a path under apt's own config directory
		if err != nil {
			continue
		}
		if _, ok := aptPeriodicUnattendedValue(data); ok {
			winner = path
		}
	}
	return winner
}

// aptReadsFragment follows apt's rule for which files in apt.conf.d it parses: a
// name of alphanumerics, hyphens and underscores, optionally ending in .conf. That
// leaves out dpkg's .dpkg-dist files and editor backups.
func aptReadsFragment(name string) bool {
	base := strings.TrimSuffix(name, ".conf")
	for _, r := range base {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_':
		default:
			return false
		}
	}
	return base != ""
}

// aptPeriodicUnattendedValue scans an apt.conf fragment and returns the last value
// assigned to APT::Periodic::Unattended-Upgrade, written as a flat key or in braced
// scopes.
func aptPeriodicUnattendedValue(data []byte) (string, bool) {
	var scopes []string
	var lastWord string
	var val string
	var found bool

	for i := 0; i < len(data); {
		c := data[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '#', c == '/' && i+1 < len(data) && data[i+1] == '/':
			for i < len(data) && data[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(data) && data[i+1] == '*':
			i += 2
			for i+1 < len(data) && (data[i] != '*' || data[i+1] != '/') {
				i++
			}
			i = min(i+2, len(data))
		case c == '"':
			i++
			var sb strings.Builder
			for i < len(data) {
				if data[i] == '\\' && i+1 < len(data) {
					sb.WriteByte(data[i+1])
					i += 2
					continue
				}
				if data[i] == '"' {
					i++
					break
				}
				sb.WriteByte(data[i])
				i++
			}
			if lastWord != "" {
				fullKey := aptFullKey(scopes, lastWord)
				if strings.EqualFold(fullKey, periodicKey) {
					val = sb.String()
					found = true
				}
				lastWord = ""
			}
		case c == '{':
			scopes = append(scopes, lastWord)
			lastWord = ""
			i++
		case c == '}':
			if len(scopes) > 0 {
				scopes = scopes[:len(scopes)-1]
			}
			lastWord = ""
			i++
		case c == ';':
			lastWord = ""
			i++
		default:
			start := i
			for i < len(data) {
				ch := data[i]
				if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' ||
					ch == '"' || ch == '{' || ch == '}' || ch == ';' || ch == '#' {
					break
				}
				if ch == '/' && i+1 < len(data) && (data[i+1] == '/' || data[i+1] == '*') {
					break
				}
				i++
			}
			if i == start {
				i++
				continue
			}
			lastWord = string(data[start:i])
		}
	}
	return val, found
}

func aptFullKey(scopes []string, key string) string {
	var parts []string
	for _, s := range scopes {
		if s = strings.Trim(s, ":"); s != "" {
			parts = append(parts, s)
		}
	}
	if key = strings.Trim(key, ":"); key != "" {
		parts = append(parts, key)
	}
	return strings.Join(parts, "::")
}
