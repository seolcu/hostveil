package platform

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Listener is one TCP socket the host is listening on.
type Listener struct {
	Addr string // bind address as ss reported it, e.g. "0.0.0.0", "::1", "*"
	Port int
	Proc string // program name from ss's -p column; "" when unknown
}

// Loopback reports whether the bind address is not reachable from the network.
// Wildcards and specific LAN or public addresses are. An IPv6 zone suffix (e.g.
// "::1%lo") is stripped before parsing.
func (l Listener) Loopback() bool {
	addr := l.Addr
	if i := strings.IndexByte(addr, '%'); i >= 0 {
		addr = addr[:i]
	}
	if ip := net.ParseIP(addr); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// Listeners lists the host's listening TCP sockets via `ss -tlnp`. The caller
// decides what a missing ss means for its domain.
func Listeners(ctx context.Context, r CommandRunner) ([]Listener, error) {
	argv := ListenersArgv()
	out, err := r.Run(ctx, argv[0], argv[1:]...)
	if err != nil {
		return nil, fmt.Errorf("listing listening sockets with ss: %w", err)
	}
	var ls []Listener
	for _, line := range strings.Split(string(out), "\n") {
		if l, ok := parseListener(line); ok {
			ls = append(ls, l)
		}
	}
	return ls, nil
}

// ListenersArgv is the exact command Listeners runs, exported so tests script the
// same one. It omits `-H`, which older iproute2 does not know.
func ListenersArgv() []string { return []string{"ss", "-tlnp"} }

// parseListener parses one `ss -tlnp` row. The local address:port is the 4th
// field and the process column (from -p) starts with "users:(". The header row
// and any malformed row are skipped.
func parseListener(line string) (Listener, bool) {
	fields := strings.Fields(line)
	if len(fields) < 4 || fields[0] == "State" { // "State" == header row
		return Listener{}, false
	}
	addr, portStr, ok := splitHostPort(fields[3])
	if !ok {
		return Listener{}, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return Listener{}, false
	}
	l := Listener{Addr: addr, Port: port}
	// Searched in the whole line, because a process name can contain spaces.
	if _, users, ok := strings.Cut(line, "users:("); ok {
		l.Proc = procName(users)
	}
	return l, true
}

// splitHostPort splits ss's "host:port" field, including bracketed IPv6 literals
// ("[fe80::1%lo]:6379") and wildcards ("*:22").
func splitHostPort(s string) (host, port string, ok bool) {
	h, p, err := net.SplitHostPort(s)
	if err != nil || p == "" {
		return "", "", false
	}
	return h, p, true
}

// procName extracts the program name from ss's process column, which reads
// `users:(("redis-server",pid=999,fd=6))`.
func procName(field string) string {
	i := strings.Index(field, `("`)
	if i < 0 {
		return ""
	}
	rest := field[i+2:]
	if j := strings.Index(rest, `"`); j >= 0 {
		return rest[:j]
	}
	return ""
}
