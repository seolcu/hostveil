package fix

import (
	"slices"
	"strings"
)

// setSSHDDirective returns sshd_config bytes with key set to value, confined to
// the file's global section, which is everything above the first Match. The first
// active directive for key there is replaced; otherwise one is added at the end
// of the section.
//
// A change inside a Match block would affect only the sessions it selects, and
// `sshd -t` would accept it, so the fix would report success with the global
// setting unchanged. internal/check/ssh also reads only the global section.
func setSSHDDirective(in []byte, key, value string) []byte {
	lines := strings.Split(string(in), "\n")

	limit := len(lines)
	for i, line := range lines {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) > 0 && strings.EqualFold(fields[0], "match") {
			limit = i
			break
		}
	}

	for i, line := range lines[:limit] {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(strings.ReplaceAll(trimmed, "=", " "))
		if len(fields) == 0 || !strings.EqualFold(fields[0], key) {
			continue
		}
		lines[i] = key + " " + value
		return []byte(strings.Join(lines, "\n"))
	}

	// The end of the file is inside the Match block, so insert above it.
	if limit < len(lines) {
		return []byte(strings.Join(slices.Insert(lines, limit, key+" "+value), "\n"))
	}

	out := strings.TrimRight(string(in), "\n")
	if out != "" {
		out += "\n"
	}
	out += key + " " + value + "\n"
	return []byte(out)
}
