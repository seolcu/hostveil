package agent

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// userHome is one account that could plausibly own an agent runtime.
type userHome struct {
	Name string
	Home string
}

// skeletonHomes are the placeholder home directories shared by system accounts.
var skeletonHomes = map[string]bool{
	"/":            true,
	"/nonexistent": true,
	"/dev/null":    true,
	"/bin/false":   true,
	"":             true,
}

// homes parses /etc/passwd for root and the regular-user UID range. Accounts
// that share a home are listed once, so one config file gives one finding.
func homes(passwdPath string) ([]userHome, error) {
	b, err := os.ReadFile(passwdPath) //nolint:gosec // G304: caller-supplied system path
	if err != nil {
		return nil, err
	}

	seen := map[string]bool{}
	var out []userHome
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 6 {
			continue
		}
		uid, err := strconv.Atoi(strings.TrimSpace(fields[2]))
		if err != nil {
			continue
		}
		if uid != 0 && (uid < 1000 || uid >= 65534) {
			continue
		}
		home := filepath.Clean(strings.TrimSpace(fields[5]))
		if skeletonHomes[home] || seen[home] {
			continue
		}
		seen[home] = true
		out = append(out, userHome{Name: fields[0], Home: home})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// install is one runtime found under one user's home.
type install struct {
	user userHome
	rt   Runtime
}

// subject identifies the install for a finding's Service field, so two users
// running the same runtime get distinct Finding.Key()s.
func (i install) subject() string { return i.rt.Name + "@" + i.user.Name }

// path resolves a home-relative path from the runtime registry.
func (i install) path(rel string) string { return filepath.Join(i.user.Home, rel) }

// installs stats each runtime's markers under each home. It never walks a home
// directory. unreadable lists homes that could not be examined and may hide a
// runtime.
func installs(hs []userHome, rts []Runtime) (found []install, unreadable []string) {
	for _, h := range hs {
		if _, err := os.Stat(h.Home); err != nil {
			if !os.IsNotExist(err) {
				unreadable = append(unreadable, h.Home)
			}
			continue
		}
		// A home with mode 0700 owned by someone else can be stat'ed, because
		// that needs only search permission on its parent, while everything
		// underneath is denied.
		blind := false
		for _, rt := range rts {
			switch installed, err := hasMarker(h.Home, rt); {
			case err != nil:
				blind = true
			case installed:
				found = append(found, install{user: h, rt: rt})
			}
		}
		if blind {
			unreadable = append(unreadable, h.Home)
		}
	}
	return found, unreadable
}

// hasMarker reports whether rt is installed under home. One marker that exists
// is enough. Otherwise any marker that could not be checked makes the answer an
// error.
func hasMarker(home string, rt Runtime) (bool, error) {
	var blind error
	for _, m := range rt.Markers {
		switch _, err := os.Stat(filepath.Join(home, m)); {
		case err == nil:
			return true, nil
		case !os.IsNotExist(err):
			blind = err
		}
	}
	return false, blind
}
