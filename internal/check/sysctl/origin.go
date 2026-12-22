package sysctl

import (
	"bufio"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// This file finds which configuration file set a running value. The fix's own
// drop-in, /etc/sysctl.d/60-hostveil-<id>.conf, loses to any file applied after
// it, so in that case the fix has to edit the file that wins.
//
// systemd-sysctl merges every sysctl.d directory into one list sorted by file
// name, and the last assignment wins. Ubuntu ships /etc/sysctl.d/99-sysctl.conf
// as a symlink to /etc/sysctl.conf. procps' `sysctl --system` orders the
// directories differently but also reads /etc/sysctl.conf last, so confFiles
// always puts it there.

// defaultConfDirs is systemd-sysctl's search path, most authoritative first. A
// file in an earlier directory masks a same-named file in a later one.
func defaultConfDirs() []string {
	return []string{
		"/etc/sysctl.d",
		"/run/sysctl.d",
		"/usr/local/lib/sysctl.d",
		"/usr/lib/sysctl.d",
		"/lib/sysctl.d",
	}
}

// defaultConfFile is the legacy single file, applied after every drop-in.
const defaultConfFile = "/etc/sysctl.conf"

// assignment is one `key = value` line of a sysctl configuration file. A higher
// rank was applied later and wins.
type assignment struct {
	Path  string
	Line  int
	Value int64
	rank  int
}

// String renders the assignment as file:line. It is the finding's "set-by"
// evidence, and internal/fix parses it back.
func (a assignment) String() string { return a.Path + ":" + strconv.Itoa(a.Line) }

// origins resolves, for every key a configuration file assigns, the assignment
// that decides it. Unreadable files are skipped: a missing origin costs only the
// more specific remediation, and the parameters themselves were still audited.
func origins(dirs []string, confFile string) map[string]assignment {
	out := map[string]assignment{}
	rank := 0
	for _, path := range confFiles(dirs, confFile) {
		rank++
		parseConf(path, rank, out)
	}
	return out
}

// confFiles lists the configuration files in the order they are applied: *.conf
// across the search path by base name, then confFile.
func confFiles(dirs []string, confFile string) []string {
	byName := map[string]string{}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".conf") {
				continue
			}
			if _, taken := byName[name]; !taken {
				byName[name] = filepath.Join(dir, name)
			}
		}
	}
	paths := make([]string, 0, len(byName)+1)
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		paths = append(paths, byName[name])
	}
	if confFile != "" {
		if _, err := os.Stat(confFile); err == nil {
			paths = append(paths, confFile)
		}
	}
	return paths
}

// parseConf reads one file's assignments into out, later lines overwriting
// earlier ones. Only integers are recorded, because readKey rejects any other
// running value.
func parseConf(path string, rank int, out map[string]assignment) {
	f, err := os.Open(path) //nolint:gosec // paths come from the fixed sysctl.d search path
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		key, value, ok := parseAssignment(sc.Text())
		if !ok {
			continue
		}
		out[key] = assignment{Path: path, Line: n, Value: value, rank: rank}
	}
}

// parseAssignment splits one configuration line. A leading "-" tells systemd to
// ignore a failure to apply it, and sysctl.d accepts slashes as separators.
func parseAssignment(line string) (key string, value int64, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
		return "", 0, false
	}
	k, v, found := strings.Cut(line, "=")
	if !found {
		return "", 0, false
	}
	k = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(k), "-"))
	if k == "" || strings.ContainsAny(k, "*?") { // glob patterns select many keys; not ours to rewrite
		return "", 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return "", 0, false
	}
	return strings.ReplaceAll(k, "/", "."), n, true
}

// originOf returns the assignment responsible for the values a rule flagged. A
// file that sets a value other than the running one did not cause it: something
// changed the parameter at runtime.
func originOf(keys []string, vals []Reading, byKey map[string]assignment) (assignment, bool) {
	var best assignment
	found := false
	for i, k := range keys {
		if !vals[i].Present {
			continue // knob absent from this kernel; nothing was audited
		}
		running := vals[i].Value
		a, ok := byKey[k]
		if !ok || a.Value != running {
			continue
		}
		if !found || a.rank > best.rank {
			best, found = a, true
		}
	}
	return best, found
}
