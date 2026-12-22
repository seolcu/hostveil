package platform

import (
	"path/filepath"
	"strings"
)

// nonLoginShellNames are matched by base name, because the path differs: nologin
// is in /usr/sbin on Debian, /sbin on RHEL, /usr/bin on Arch and under
// /run/current-system on NixOS. "true" exits immediately, so it ends the session
// as "false" does.
var nonLoginShellNames = map[string]bool{
	"nologin": true,
	"false":   true,
	"true":    true,
}

// IsNonLoginShell reports whether a passwd shell field means the account cannot
// start an interactive session. An empty field counts: it appears on accounts
// created without a shell.
func IsNonLoginShell(shell string) bool {
	s := strings.TrimSpace(shell)
	if s == "" {
		return true
	}
	return nonLoginShellNames[filepath.Base(s)]
}
