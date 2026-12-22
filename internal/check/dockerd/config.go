package dockerd

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/seolcu/hostveil/internal/platform"
)

// maxConfigBytes bounds the daemon.json read.
const maxConfigBytes = 1 << 20

// config is the daemon's socket and TLS configuration, merged from daemon.json
// and the service unit's ExecStart. `docker info` does not report these settings.
type config struct {
	hosts     []string
	tls       bool
	tlsVerify bool

	inFile bool // daemon.json contributed
	inUnit bool // the unit's ExecStart contributed

	// Where each host came from: a fix has to remove an endpoint from the source
	// that declared it.
	fileHosts []string
	unitHosts []string
	unitArgv  []string
	path      string
	unit      string
}

// origin names where the operator will find these settings.
func (c config) origin() string {
	switch {
	case c.inFile && c.inUnit:
		return "daemon.json and the service unit"
	case c.inUnit:
		return "the service unit's ExecStart"
	default:
		return "daemon.json"
	}
}

// exposedEndpoints lists the configured TCP endpoints reachable from off this
// host, sorted. A loopback TCP socket is excluded: it is the documented way to put
// a proxy in front of the daemon.
func (c config) exposedEndpoints() []string {
	var out []string
	for _, h := range c.hosts {
		host, _, ok := splitEndpoint(h)
		if !ok {
			continue
		}
		// A wildcard, an empty host or a name all count as reachable.
		if (platform.Listener{Addr: host}).Loopback() {
			continue
		}
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// splitEndpoint parses a Docker host string such as "tcp://0.0.0.0:2375". ok is
// false for anything that is not TCP.
func splitEndpoint(h string) (host string, port int, ok bool) {
	rest, found := strings.CutPrefix(strings.TrimSpace(h), "tcp://")
	if !found {
		return "", 0, false
	}
	hostPart, portPart, err := net.SplitHostPort(rest)
	if err != nil {
		// "tcp://0.0.0.0" is legal and uses the default port.
		return strings.Trim(rest, "[]"), 2375, true
	}
	p, err := strconv.Atoi(portPart)
	if err != nil {
		return "", 0, false
	}
	return hostPart, p, true
}

// readConfig merges daemon.json with the unit's ExecStart flags. Either can set
// the sockets, so both have to be read for the answer to be known. An absent
// daemon.json sets nothing and is a complete answer.
func (c *Checker) readConfig(ctx context.Context, env platform.Env) (config, bool, string) {
	var cfg config
	var failed []string

	fileCfg, err := readDaemonJSON(c.DaemonConfig)
	switch {
	case err == nil:
		cfg = fileCfg
		cfg.fileHosts = fileCfg.hosts
	case os.IsNotExist(err):
	default:
		failed = append(failed, fmt.Sprintf("cannot read %s", c.DaemonConfig))
	}

	cfg.path, cfg.unit = c.DaemonConfig, c.Unit
	unitHosts, unitTLS, unitVerify, unitArgv, unitReason := c.readUnit(ctx, env)
	if unitReason == "" {
		cfg.inUnit = true
		cfg.unitHosts = unitHosts
		cfg.unitArgv = unitArgv
		cfg.hosts = append(cfg.hosts, unitHosts...)
		cfg.tls = cfg.tls || unitTLS
		cfg.tlsVerify = cfg.tlsVerify || unitVerify
	}

	// Both sources are needed: a unit with no -H flags leaves daemon.json in
	// control of the sockets, so an unreadable daemon.json is a gap too.
	if unitReason != "" {
		if len(failed) > 0 {
			return config{}, false, failed[0] + " and " + unitReason + "; whether the Docker API is " +
				"open to the network was not checked"
		}
		return config{}, false, unitReason + "; whether the Docker API is open to the network was " +
			"not checked"
	}
	if len(failed) > 0 {
		return config{}, false, failed[0] + "; whether the Docker API is open to the network was not " +
			"checked"
	}
	return cfg, true, ""
}

// daemonJSON is the part of daemon.json this domain needs.
type daemonJSON struct {
	Hosts     []string `json:"hosts"`
	TLS       *bool    `json:"tls"`
	TLSVerify *bool    `json:"tlsverify"`
	TLSCert   string   `json:"tlscert"`
}

func readDaemonJSON(path string) (config, error) {
	b, err := platform.ReadFileNoFollow(path, maxConfigBytes)
	if err != nil {
		return config{}, err
	}
	// dockerd accepts an empty file as no options set.
	if len(strings.TrimSpace(string(b))) == 0 {
		return config{inFile: true}, nil
	}
	var d daemonJSON
	if err := json.Unmarshal(b, &d); err != nil {
		return config{}, fmt.Errorf("parsing %s: %w", path, err)
	}
	cfg := config{hosts: d.Hosts, inFile: true}
	// dockerd turns TLS on when a certificate is set without the `tls` switch.
	cfg.tls = (d.TLS != nil && *d.TLS) || d.TLSCert != ""
	cfg.tlsVerify = d.TLSVerify != nil && *d.TLSVerify
	// tlsverify implies tls in dockerd.
	cfg.tls = cfg.tls || cfg.tlsVerify
	return cfg, nil
}

// readUnit reads daemon flags from the service unit's ExecStart, where packages
// put the listening socket.
//
// `systemctl show` exits 0 and prints an empty ExecStart for a unit that does not
// exist, as on a host with snap or rootless Docker. LoadState tells that apart
// from a unit with no flags. reason says why the unit could not be read.
func (c *Checker) readUnit(ctx context.Context, env platform.Env) (hosts []string, tls, verify bool, argvs []string, reason string) {
	if env.ServiceManager != platform.SMSystemd {
		return nil, false, false, nil, "this host does not run systemd, so Docker's start-up options " +
			"could not be read"
	}
	out, err := env.Runner.Run(ctx, "systemctl", "show", c.Unit, "--property=LoadState,ExecStart", "--no-pager")
	if err != nil {
		return nil, false, false, nil, "cannot inspect the " + c.Unit + " unit"
	}
	if state := platform.ShowProperty(string(out), "LoadState"); state != "loaded" {
		return nil, false, false, nil, "systemd has no " + c.Unit + " (LoadState=" + state + "), so " +
			"Docker's start-up options could not be read"
	}
	argvs = platform.ExecStartArgv(string(out))
	for _, argv := range argvs {
		h, t, v := parseDaemonFlags(argv)
		hosts = append(hosts, h...)
		tls = tls || t
		verify = verify || v
	}
	return hosts, tls, verify, argvs, ""
}

// parseDaemonFlags reads the socket and TLS flags from one dockerd argv.
func parseDaemonFlags(argv string) (hosts []string, tls, verify bool) {
	fields := strings.Fields(argv)
	for i := 0; i < len(fields); i++ {
		arg := fields[i]
		// The short flag also takes its value with nothing between: -Htcp://…
		if v, ok := strings.CutPrefix(arg, "-H"); ok && v != "" && v[0] != '=' {
			hosts = append(hosts, v)
			continue
		}
		// The value is attached with "=" or is the next field.
		name, val, attached := strings.Cut(arg, "=")
		next := func() (string, bool) {
			if attached {
				return val, true
			}
			if i+1 < len(fields) {
				i++
				return fields[i], true
			}
			return "", false
		}
		switch name {
		case "-H", "--host":
			if v, ok := next(); ok {
				hosts = append(hosts, v)
			}
		case "--tlsverify":
			// A bare flag is on.
			verify = !attached || val != "false"
		case "--tls":
			tls = !attached || val != "false"
		case "--tlscert", "--tlscacert", "--tlskey":
			if _, ok := next(); ok {
				tls = true
			}
		}
	}
	return hosts, tls, verify
}
