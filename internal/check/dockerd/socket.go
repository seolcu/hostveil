package dockerd

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/seolcu/hostveil/internal/platform"
)

// socket is the local unix socket's mode and owning group.
type socket struct {
	path  string
	perm  fs.FileMode
	gid   uint32
	group string // resolved name, or the numeric gid if it has none
}

// member is one account that holds the socket's group.
type member struct {
	name string
	// system marks a service account, which does not log in interactively.
	system bool
}

// readSocket stats the daemon's unix socket. A missing socket is absent and not a
// failure: the daemon answered, so the client reaches it over DOCKER_HOST.
func (c *Checker) readSocket() (s socket, known, absent bool, reason string) {
	fi, err := os.Stat(c.SocketPath)
	switch {
	case err == nil:
	case os.IsNotExist(err):
		return socket{}, false, true, ""
	default:
		return socket{}, false, false,
			fmt.Sprintf("cannot inspect %s; its permissions and owning group were not audited", c.SocketPath)
	}

	s = socket{path: c.SocketPath, perm: fi.Mode().Perm()}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		// No unix ownership information. The mode is still known, and the group
		// rule reports its own gap.
		return s, true, false, ""
	}
	s.gid = st.Gid
	s.group = c.groupName(st.Gid)
	return s, true, false, ""
}

// groupName resolves a gid to its name, falling back to the number. The group is
// looked up by gid because daemon.json's "group" key and the socket unit's
// SocketGroup can name any group.
func (c *Checker) groupName(gid uint32) string {
	f, err := os.Open(c.GroupPath)
	if err != nil {
		return strconv.FormatUint(uint64(gid), 10)
	}
	defer func() { _ = f.Close() }()

	want := strconv.FormatUint(uint64(gid), 10)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) >= 3 && fields[2] == want {
			return fields[0]
		}
	}
	return want
}

// readMembers lists the accounts in the socket's group, except root. Both the
// member list in /etc/group and the primary groups in /etc/passwd count: `useradd
// -g docker` leaves an entry only in the second.
func (c *Checker) readMembers(gid uint32) ([]member, bool, string) {
	secondary, err := c.secondaryMembers(gid)
	if err != nil {
		return nil, false, fmt.Sprintf("cannot read %s; the accounts holding the Docker socket's group were not audited", c.GroupPath)
	}
	accounts, err := c.accounts()
	if err != nil {
		return nil, false, fmt.Sprintf("cannot read %s; the accounts holding the Docker socket's group were not audited", c.PasswdPath)
	}

	held := map[string]bool{}
	for _, n := range secondary {
		held[n] = true
	}
	for _, a := range accounts {
		if a.gid == gid {
			held[a.name] = true
		}
	}
	delete(held, "root")

	var out []member
	for name := range held {
		m := member{name: name}
		if a, ok := accounts[name]; ok {
			m.system = a.system()
		} else {
			// In /etc/group but not in /etc/passwd: the account was removed.
			m.system = true
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, true, ""
}

func (c *Checker) secondaryMembers(gid uint32) ([]string, error) {
	f, err := os.Open(c.GroupPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	want := strconv.FormatUint(uint64(gid), 10)
	var names []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) < 4 || fields[2] != want {
			continue
		}
		for _, n := range strings.Split(fields[3], ",") {
			if n = strings.TrimSpace(n); n != "" {
				names = append(names, n)
			}
		}
	}
	return names, sc.Err()
}

// account is one /etc/passwd entry.
type account struct {
	name  string
	uid   uint32
	gid   uint32
	shell string
}

// system reports whether this is a service account: a uid below 1000, or a
// non-login shell, which CI runners and agents often have above that range.
func (a account) system() bool {
	return a.uid < 1000 || platform.IsNonLoginShell(a.shell)
}

func (c *Checker) accounts() (map[string]account, error) {
	f, err := os.Open(c.PasswdPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	out := map[string]account{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) < 7 {
			continue
		}
		uid, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			continue
		}
		gid, err := strconv.ParseUint(fields[3], 10, 32)
		if err != nil {
			continue
		}
		out[fields[0]] = account{
			name:  fields[0],
			uid:   uint32(uid),
			gid:   uint32(gid),
			shell: fields[6],
		}
	}
	return out, sc.Err()
}
