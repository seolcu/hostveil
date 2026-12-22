// Package ssh audits the OpenSSH server configuration by parsing sshd_config
// and its Include files.
package ssh

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// Checker audits the OpenSSH server configuration.
type Checker struct {
	// ConfigPath is the sshd_config to read; overridable for tests.
	ConfigPath string
	// ShadowPath is read only for root's password field; empty skips it.
	ShadowPath string
}

// New returns an SSH checker reading the system sshd_config.
func New() *Checker {
	return &Checker{ConfigPath: "/etc/ssh/sshd_config", ShadowPath: "/etc/shadow"}
}

// Source identifies the SSH domain.
func (*Checker) Source() model.Source { return model.SourceSSH }

// Available requires a readable sshd_config. A missing file means no SSH server
// to audit.
func (c *Checker) Available(_ context.Context, _ platform.Env) (bool, string) {
	f, err := os.Open(c.ConfigPath) // fixed system path
	if err != nil {
		switch {
		case os.IsNotExist(err):
			return false, "OpenSSH server not configured (no sshd_config)"
		case os.IsPermission(err):
			return false, "cannot read sshd_config without root; re-run with sudo to scan SSH"
		default:
			return false, "cannot read sshd_config: " + err.Error()
		}
	}
	_ = f.Close()
	return true, ""
}

// Check parses sshd_config and applies the hardening rules. An unread include or
// a Match block could override any finding, so either one makes the domain
// Degraded.
func (c *Checker) Check(_ context.Context, _ platform.Env) ([]model.Finding, error) {
	cfg, gaps, err := parseConfigFile(c.ConfigPath)
	if err != nil {
		return nil, err
	}
	findings := auditConfig(cfg, c.ConfigPath)
	if rootPasswordLocked(c.ShadowPath) {
		for i := range findings {
			if findings[i].ID == "ssh.rootlogin" {
				markRootLocked(&findings[i])
			}
		}
	}

	var cov check.Coverage
	cov.Covered(cfg.filesRead)
	if len(gaps.unread) > 0 {
		cov.Missed(len(gaps.unread), "could not read included sshd config: "+
			strings.Join(gaps.unread, ", ")+"; settings there may override what was scanned")
	}
	if gaps.matchIn != "" {
		// Zero units: the directives inside the block were not counted.
		cov.Missed(0, "stopped at a Match block in "+gaps.matchIn+
			": directives inside conditional blocks were not evaluated, and one there may "+
			"re-enable what was scanned as disabled")
	}
	return findings, cov.Err()
}

// rootPasswordLocked reports whether root's shadow password field is locked
// (starts with "!" or "*"), as Debian, Ubuntu and cloud images ship it. An
// unreadable file or a missing root entry answers false.
func rootPasswordLocked(shadowPath string) bool {
	if shadowPath == "" {
		return false
	}
	data, err := platform.ReadFileBounded(shadowPath, 1<<20)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 2 || fields[0] != "root" {
			continue
		}
		return strings.HasPrefix(fields[1], "!") || strings.HasPrefix(fields[1], "*")
	}
	return false
}

// markRootLocked makes ssh.rootlogin Auto when root has no usable password. The
// fix refuses password logins as root and keeps key logins, so with the password
// locked it cannot cut off any access that works today.
func markRootLocked(f *model.Finding) {
	f.Remediation = model.RemediationAuto
	if f.Evidence == nil {
		f.Evidence = map[string]string{}
	}
	f.Evidence["root password"] = "locked"
}

// coverageGaps is what the parse did not cover: files it could not read, and the
// file whose Match block it stopped at.
type coverageGaps struct {
	unread  []string
	matchIn string
}

// sshdConfig is the effective configuration: the first value seen for each
// keyword and the file it came from. A fix has to edit that file, or its change
// stays overridden.
type sshdConfig struct {
	values    map[string]string
	origin    map[string]string
	order     map[string]int
	seq       int
	filesRead int
}

// maxIncludeDepth mirrors OpenSSH's own nesting limit.
const maxIncludeDepth = 16

// parseConfigFile parses sshd_config into effective directive values. sshd keeps
// the first value obtained for each keyword and expands an Include in place, so
// an include at the top of the file (as on Debian, Ubuntu and cloud images) wins
// over the lines below it. Parsing stops at the first Match block, whose
// overrides are conditional.
func parseConfigFile(path string) (sshdConfig, coverageGaps, error) {
	p := &includeParser{
		baseDir: filepath.Dir(path),
		cfg: sshdConfig{
			values: map[string]string{},
			origin: map[string]string{},
			order:  map[string]int{},
		},
		visited: map[string]bool{},
	}
	data, err := platform.ReadFileBounded(path, 4<<20)
	if err != nil {
		return p.cfg, coverageGaps{}, err
	}
	p.visited[path] = true
	p.cfg.filesRead++
	p.parse(data, path, 0)
	return p.cfg, coverageGaps{unread: p.unread, matchIn: p.matchIn}, nil
}

type includeParser struct {
	baseDir string
	cfg     sshdConfig
	visited map[string]bool
	unread  []string
	stopped bool // hit a Match block
	// matchIn is the file the first Match block was found in. It is reported as
	// a coverage gap: `Match Address 0.0.0.0/0` can re-enable passwords for every
	// connection.
	matchIn string
}

// parse reads one config file's directives into the effective config. The
// scanner stops at a line over 64 KiB, and every directive after it would read as
// unset, so such a file is recorded as unread.
func (p *includeParser) parse(data []byte, path string, depth int) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	defer func() {
		if sc.Err() != nil {
			// The caller already counted this file as read.
			p.cfg.filesRead--
			p.unread = append(p.unread, path)
		}
	}()
	for sc.Scan() {
		if p.stopped {
			return
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := splitDirective(line)
		if !ok {
			continue
		}
		switch strings.ToLower(key) {
		case "match":
			p.stopped = true
			p.matchIn = path
			return
		case "include":
			p.include(val, depth)
		default:
			p.set(strings.ToLower(key), val, path)
		}
	}
}

func (p *includeParser) set(key, val, path string) {
	if _, seen := p.cfg.values[key]; seen {
		return // sshd keeps the first value obtained
	}
	if p.cfg.order == nil {
		p.cfg.order = map[string]int{}
	}
	p.cfg.seq++
	p.cfg.values[key] = val
	p.cfg.origin[key] = path
	p.cfg.order[key] = p.cfg.seq
}

// include expands one Include directive in place. sshd reads glob matches in
// sorted order.
func (p *includeParser) include(val string, depth int) {
	if depth >= maxIncludeDepth {
		return
	}
	for _, pattern := range splitSSHArgs(val) {
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(p.baseDir, pattern)
		}
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue // malformed pattern; sshd rejects the whole config
		}
		if len(matches) == 0 && strings.ContainsAny(pattern, "*?[") {
			if _, rerr := os.ReadDir(filepath.Dir(pattern)); rerr != nil && !os.IsNotExist(rerr) {
				p.unread = append(p.unread, pattern)
			}
			continue
		}
		if len(matches) == 0 {
			if _, serr := os.Stat(pattern); serr != nil && !os.IsNotExist(serr) {
				p.unread = append(p.unread, pattern)
			}
			continue
		}
		sort.Strings(matches)
		for _, m := range matches {
			if p.stopped {
				return
			}
			p.readInto(m, depth)
		}
	}
}

func (p *includeParser) readInto(path string, depth int) {
	if p.visited[path] {
		return // cycle, or the same file reached by two patterns
	}
	p.visited[path] = true

	info, err := os.Stat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			p.unread = append(p.unread, path)
		}
		return
	}
	if info.IsDir() {
		return // sshd ignores directories matched by a glob
	}
	data, err := platform.ReadFileBounded(path, 4<<20)
	if err != nil {
		p.unread = append(p.unread, path)
		return
	}
	p.cfg.filesRead++
	p.parse(data, path, depth+1)
}

func splitDirective(line string) (key, val string, ok bool) {
	// Directives are "Keyword value", optionally separated by '=' and with
	// double-quoted arguments per sshd_config(5).
	line = strings.TrimSpace(line)
	if line == "" {
		return "", "", false
	}
	end := strings.IndexAny(line, " \t=")
	if end <= 0 {
		return "", "", false
	}
	key = line[:end]
	rest := strings.TrimLeft(line[end:], " \t")
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	if rest == "" {
		return "", "", false
	}
	if strings.EqualFold(key, "include") {
		return key, rest, true
	}
	args := splitSSHArgs(rest)
	if len(args) == 0 {
		return "", "", false
	}
	return key, strings.Join(args, " "), true
}

// splitSSHArgs splits a directive's arguments. sshd starts a comment at an unquoted
// `#` that begins an argument; one inside an argument is part of it.
func splitSSHArgs(s string) []string {
	var out []string
	for i := 0; i < len(s); {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) || s[i] == '#' {
			break
		}
		if s[i] == '"' {
			i++
			start := i
			for i < len(s) && s[i] != '"' {
				i++
			}
			out = append(out, s[start:i])
			if i < len(s) && s[i] == '"' {
				i++
			}
			continue
		}
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		out = append(out, s[start:i])
	}
	return out
}

func effective(cfg sshdConfig, key, def string) string {
	if v, ok := cfg.values[strings.ToLower(key)]; ok {
		return strings.ToLower(v)
	}
	return def
}

// configFor names the file a fix must edit to change key: the one that sets it,
// or the top-level file when nothing does.
func configFor(cfg sshdConfig, mainPath, key string) model.FindingOption {
	if origin, ok := cfg.origin[strings.ToLower(key)]; ok {
		return model.WithEvidence("config", origin)
	}
	return model.WithEvidence("config", mainPath)
}

func auditConfig(cfg sshdConfig, path string) []model.Finding {
	var out []model.Finding

	if effective(cfg, "PermitRootLogin", "prohibit-password") == "yes" {
		out = append(out, model.NewFinding("ssh.rootlogin", "SSH permits root login with a password",
			model.SeverityHigh, model.SourceSSH, model.RemediationReview,
			model.WithDescription("Allowing root to log in over SSH with a password makes the account with full control a direct brute-force target. A single guessed password is a full host compromise."),
			model.WithHowToFix("Set `PermitRootLogin prohibit-password` (key-only) or `no`, and log in as a normal user with sudo instead."),
			configFor(cfg, path, "PermitRootLogin")))
	}

	if effective(cfg, "PermitEmptyPasswords", "no") == "yes" {
		out = append(out, model.NewFinding("ssh.emptypasswords", "SSH allows empty passwords",
			model.SeverityHigh, model.SourceSSH, model.RemediationAuto,
			model.WithDescription("Accounts with no password could be logged into by anyone. This is almost never intended and is trivially exploitable."),
			model.WithHowToFix("Set `PermitEmptyPasswords no` in sshd_config."),
			configFor(cfg, path, "PermitEmptyPasswords")))
	}

	if effective(cfg, "PasswordAuthentication", "yes") == "yes" {
		out = append(out, model.NewFinding("ssh.passwordauth", "SSH allows password authentication",
			model.SeverityMedium, model.SourceSSH, model.RemediationReview,
			model.WithDescription("Password logins are vulnerable to brute-force and credential-stuffing attacks that key-based authentication is immune to. Bots constantly scan the internet for SSH servers accepting passwords."),
			model.WithHowToFix("Set up an SSH key, then set `PasswordAuthentication no`. Make sure your key works before disabling passwords so you do not lock yourself out."),
			configFor(cfg, path, "PasswordAuthentication")))
	}

	if tries := atoiDefault(effective(cfg, "MaxAuthTries", "6"), 6); tries > 3 {
		out = append(out, model.NewFinding("ssh.maxauthtries", "SSH allows many authentication attempts per connection",
			model.SeverityLow, model.SourceSSH, model.RemediationAuto,
			model.WithDescription("A high MaxAuthTries lets an attacker try many passwords per connection, speeding up brute-force attacks."),
			model.WithHowToFix("Lower `MaxAuthTries` to 3."),
			model.WithEvidence("value", strconv.Itoa(tries)), configFor(cfg, path, "MaxAuthTries")))
	}

	if effective(cfg, "X11Forwarding", "no") == "yes" {
		out = append(out, model.NewFinding("ssh.x11forwarding", "SSH X11 forwarding is enabled",
			model.SeverityLow, model.SourceSSH, model.RemediationAuto,
			model.WithDescription("X11 forwarding widens the attack surface and is rarely needed on a headless server."),
			model.WithHowToFix("Set `X11Forwarding no` unless you specifically forward graphical applications."),
			configFor(cfg, path, "X11Forwarding")))
	}

	// sshd's default is 120 seconds, so this fires on an untouched config. 0
	// means no limit.
	grace := effective(cfg, "LoginGraceTime", "120")
	if secs, ok := parseSSHDuration(grace); ok && (secs == 0 || secs > 60) {
		out = append(out, model.NewFinding("ssh.logingracetime", "SSH keeps unauthenticated connections open too long",
			model.SeverityLow, model.SourceSSH, model.RemediationAuto,
			model.WithDescription("LoginGraceTime is how long sshd waits for a connection to authenticate before dropping it. A long (or unlimited) window lets scanning bots hold many half-open connections and gives every brute-force attempt more room."),
			model.WithHowToFix("Set `LoginGraceTime 60` or lower."),
			model.WithEvidence("value", grace), configFor(cfg, path, "LoginGraceTime")))
	}

	if v := effective(cfg, "GatewayPorts", "no"); v == "yes" || v == "clientspecified" {
		out = append(out, model.NewFinding("ssh.gatewayports", "SSH exposes remote-forwarded ports to the network",
			model.SeverityMedium, model.SourceSSH, model.RemediationReview,
			model.WithDescription("With GatewayPorts enabled, a port forwarded with `ssh -R` listens on all interfaces instead of loopback, so anyone who can reach this host can use the tunnel; effectively publishing whatever the tunnel reaches."),
			model.WithHowToFix("Set `GatewayPorts no` so remote-forwarded ports bind to loopback only. If a tunnel must be public, front it with a reverse proxy that authenticates."),
			model.WithEvidence("value", v), configFor(cfg, path, "GatewayPorts")))
	}

	if effective(cfg, "HostbasedAuthentication", "no") == "yes" {
		out = append(out, model.NewFinding("ssh.hostbasedauth", "SSH trusts other hosts' identities for login",
			model.SeverityMedium, model.SourceSSH, model.RemediationReview,
			model.WithDescription("Host-based authentication lets users log in because of which machine they connect from, without any per-user credential. Compromising one trusted host then opens this one."),
			model.WithHowToFix("Set `HostbasedAuthentication no` and use per-user SSH keys instead."),
			configFor(cfg, path, "HostbasedAuthentication")))
	}

	if effective(cfg, "PermitUserEnvironment", "no") == "yes" {
		out = append(out, model.NewFinding("ssh.permituserenvironment", "SSH users can inject environment variables into sessions",
			model.SeverityMedium, model.SourceSSH, model.RemediationReview,
			model.WithDescription("PermitUserEnvironment lets an account supply environment variables from ~/.ssh/environment and authorized_keys. Variables such as library and interpreter paths can change what privileged login scripts execute."),
			model.WithHowToFix("Set `PermitUserEnvironment no` unless a reviewed login workflow explicitly depends on it."),
			configFor(cfg, path, "PermitUserEnvironment")))
	}

	if effective(cfg, "PermitTunnel", "no") != "no" {
		out = append(out, model.NewFinding("ssh.permittunnel", "SSH users can create layer-3 network tunnels",
			model.SeverityMedium, model.SourceSSH, model.RemediationReview,
			model.WithDescription("PermitTunnel allows authenticated users to create tun/tap devices and route traffic through the server, bypassing network boundaries that ordinary port forwarding cannot cross."),
			model.WithHowToFix("Set `PermitTunnel no` unless this server intentionally provides an SSH VPN."),
			configFor(cfg, path, "PermitTunnel")))
	}

	// Defaults are sshd's own, so a directive nobody wrote is still judged.
	type hardeningRule struct {
		id, key, want, def, title, desc string
		severity                        model.Severity
		remediation                     model.RemediationKind
		weak                            func(string) bool
	}
	rules := []hardeningRule{
		{"ssh.allowtcpforwarding", "AllowTcpForwarding", "no", "yes", "SSH users can forward arbitrary TCP connections", "TCP forwarding lets an authenticated account tunnel traffic through this server and cross network boundaries that do not otherwise expose the destination.", model.SeverityMedium, model.RemediationReview, func(v string) bool { return v != "no" }},
		{"ssh.clientalivecountmax", "ClientAliveCountMax", "2", "3", "SSH retains too many unanswered client keepalives", "Bounding unanswered keepalives clears abandoned authenticated sessions sooner and reduces the time a stolen connection remains usable.", model.SeverityLow, model.RemediationAuto, func(v string) bool { return atoiDefault(v, 3) > 2 }},
		{"ssh.clientaliveinterval", "ClientAliveInterval", "300", "0", "SSH does not probe idle clients", "Without a client-alive interval, dead authenticated sessions can remain allocated indefinitely and are harder for operators to distinguish from active access.", model.SeverityLow, model.RemediationAuto, func(v string) bool { return atoiDefault(v, 0) == 0 || atoiDefault(v, 0) > 300 }},
		{"ssh.fingerprinthash", "FingerprintHash", "sha256", "sha256", "SSH host-key fingerprints are not pinned to SHA-256", "SHA-256 fingerprints avoid the collision weaknesses and confusing presentation of legacy MD5 host-key fingerprints.", model.SeverityLow, model.RemediationAuto, func(v string) bool { return v != "sha256" }},
		{"ssh.ignorerhosts", "IgnoreRhosts", "yes", "yes", "SSH may honor legacy rhosts trust files", "Legacy rhosts trust delegates authentication to host names and local files instead of per-user credentials.", model.SeverityMedium, model.RemediationAuto, func(v string) bool { return v != "yes" }},
		{"ssh.loglevel", "LogLevel", "verbose", "info", "SSH authentication logging lacks key fingerprints", "Verbose SSH logging records the key fingerprint used for authentication, giving incident responders a useful identity trail without logging session contents.", model.SeverityLow, model.RemediationAuto, func(v string) bool { return v != "verbose" }},
		{"ssh.maxsessions", "MaxSessions", "2", "10", "One SSH connection can open many sessions", "A high multiplexed-session limit gives one authenticated connection more capacity for lateral movement and resource exhaustion.", model.SeverityLow, model.RemediationReview, func(v string) bool { return atoiDefault(v, 10) > 2 }},
		{"ssh.printlastlog", "PrintLastLog", "yes", "yes", "SSH does not show the previous login", "Showing the previous login gives users an immediate signal that their account was accessed at an unexpected time.", model.SeverityLow, model.RemediationAuto, func(v string) bool { return v != "yes" }},
		{"ssh.strictmodes", "StrictModes", "yes", "yes", "SSH does not enforce ownership of login files", "StrictModes refuses keys and login files whose ownership or permissions would let another user replace them.", model.SeverityMedium, model.RemediationAuto, func(v string) bool { return v != "yes" }},
		{"ssh.tcpkeepalive", "TCPKeepAlive", "no", "yes", "SSH trusts unauthenticated TCP keepalive packets", "TCP keepalives are spoofable and do not prove the client is still present; encrypted client-alive messages provide the meaningful liveness check.", model.SeverityLow, model.RemediationAuto, func(v string) bool { return v != "no" }},
		{"ssh.usedns", "UseDNS", "no", "no", "SSH performs reverse DNS during login", "Reverse DNS adds a network dependency to authentication and can make logins stall when DNS is slow or attacker-controlled.", model.SeverityLow, model.RemediationAuto, func(v string) bool { return v != "no" }},
		{"ssh.allowagentforwarding", "AllowAgentForwarding", "no", "yes", "SSH users can forward authentication agents", "Agent forwarding lets processes on this server ask a user's local agent to authenticate elsewhere, extending a compromised host's reach.", model.SeverityMedium, model.RemediationReview, func(v string) bool { return v != "no" }},
	}
	for _, r := range rules {
		value := effective(cfg, r.key, r.def)
		if !r.weak(value) {
			continue
		}
		out = append(out, model.NewFinding(r.id, r.title, r.severity, model.SourceSSH, r.remediation,
			model.WithDescription(r.desc),
			model.WithHowToFix("Set `"+r.key+" "+r.want+"` in sshd_config."),
			model.WithEvidence("value", value), configFor(cfg, path, r.key)))
	}

	// Only when PasswordAuthentication is off: keyboard-interactive then still
	// runs the PAM password prompt. ChallengeResponseAuthentication is the
	// pre-8.7 alias, and sshd applies first-seen precedence across both names.
	kbdKey, kbd := effectiveAlias(cfg, "KbdInteractiveAuthentication", "ChallengeResponseAuthentication", "yes")
	if kbd == "yes" && effective(cfg, "PasswordAuthentication", "yes") == "no" {
		out = append(out, model.NewFinding("ssh.kbdinteractive", "SSH still accepts interactive password prompts",
			model.SeverityMedium, model.SourceSSH, model.RemediationReview,
			model.WithDescription("PasswordAuthentication is off, but keyboard-interactive authentication is still on, and on most systems it asks PAM for the very same password. The brute-force protection you configured is not in force."),
			model.WithHowToFix("Set `KbdInteractiveAuthentication no`. Careful: PAM-based one-time codes (2FA prompts) also use this mechanism, so keep it if your logins go through one."),
			model.WithEvidence("directive", kbdKey), configFor(cfg, path, kbdKey)))
	}

	return out
}

func effectiveAlias(cfg sshdConfig, primary, alias, def string) (key, val string) {
	pLow, aLow := strings.ToLower(primary), strings.ToLower(alias)
	pv, pOK := cfg.values[pLow]
	av, aOK := cfg.values[aLow]
	switch {
	case pOK && aOK:
		po, ao := cfg.order[pLow], cfg.order[aLow]
		if ao > 0 && (po == 0 || ao < po) {
			return alias, strings.ToLower(av)
		}
		return primary, strings.ToLower(pv)
	case pOK:
		return primary, strings.ToLower(pv)
	case aOK:
		return alias, strings.ToLower(av)
	default:
		return primary, def
	}
}

// parseSSHDuration parses sshd's time format: a bare number of seconds, or
// chained quantity[unit] pairs ("90", "2m", "1h30m"). ok is false for anything
// else.
func parseSSHDuration(s string) (seconds int, ok bool) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return 0, false
	}
	total, num, haveDigits := 0, 0, false
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			num = num*10 + int(c-'0')
			haveDigits = true
		case c == 's' || c == 'm' || c == 'h' || c == 'd' || c == 'w':
			if !haveDigits {
				return 0, false
			}
			mult := map[byte]int{'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}[c]
			total += num * mult
			num, haveDigits = 0, false
		default:
			return 0, false
		}
	}
	if haveDigits {
		total += num
	}
	return total, true
}

func atoiDefault(s string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return n
	}
	return def
}
