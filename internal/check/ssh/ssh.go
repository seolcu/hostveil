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
			return false, "no SSH server is configured here (no sshd_config)"
		case os.IsPermission(err):
			return false, "cannot read sshd_config without root; re-run with sudo"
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
	if len(gaps.matchIn) > 0 {
		// Zero units: the directives inside the block were not counted.
		cov.Missed(0, "stopped at a Match block in "+strings.Join(gaps.matchIn, ", ")+": rules inside it apply only "+
			"to some connections and were not checked, and one of them may turn back on something "+
			"reported here as off")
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
// files it stopped reading at a Match block.
type coverageGaps struct {
	unread  []string
	matchIn []string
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
// over the lines below it. Parsing of a file stops at its first Match block, whose
// overrides are conditional. A Match block ends with the file it is in, so the
// files after an include that has one still apply to every connection.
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
	// matchIn lists the files with a Match block. They are reported as a coverage
	// gap: `Match Address 0.0.0.0/0` can re-enable passwords for every connection.
	matchIn []string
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
			p.matchIn = append(p.matchIn, path)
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
			model.WithDescription("Anyone who guesses root's password gets full control of this "+
				"server, and bots try root on every SSH server they find."),
			model.WithHowToFix("Set `PermitRootLogin prohibit-password` to allow root only with an "+
				"SSH key, or `no` to refuse root entirely. Then log in as a normal user and use sudo."),
			configFor(cfg, path, "PermitRootLogin")))
	}

	if effective(cfg, "PermitEmptyPasswords", "no") == "yes" {
		out = append(out, model.NewFinding("ssh.emptypasswords", "SSH allows empty passwords",
			model.SeverityHigh, model.SourceSSH, model.RemediationAuto,
			model.WithDescription("Anyone can log in to an account that has no password."),
			model.WithHowToFix("Set `PermitEmptyPasswords no` in sshd_config."),
			configFor(cfg, path, "PermitEmptyPasswords")))
	}

	if effective(cfg, "PasswordAuthentication", "yes") == "yes" {
		out = append(out, model.NewFinding("ssh.passwordauth", "SSH allows password authentication",
			model.SeverityMedium, model.SourceSSH, model.RemediationReview,
			model.WithDescription("Bots constantly try guessed and leaked passwords on SSH servers. "+
				"They cannot guess an SSH key."),
			model.WithHowToFix("Set up an SSH key and check that you can log in with it. Then set "+
				"`PasswordAuthentication no`. If the key does not work, turning passwords off locks "+
				"you out."),
			configFor(cfg, path, "PasswordAuthentication")))
	}

	if tries := atoiDefault(effective(cfg, "MaxAuthTries", "6"), 6); tries > 3 {
		out = append(out, model.NewFinding("ssh.maxauthtries", "SSH allows many authentication attempts per connection",
			model.SeverityLow, model.SourceSSH, model.RemediationAuto,
			model.WithDescription("A high MaxAuthTries lets an attacker try many passwords on one "+
				"connection, which speeds up password guessing."),
			model.WithHowToFix("Lower `MaxAuthTries` to 3."),
			model.WithEvidence("value", strconv.Itoa(tries)), configFor(cfg, path, "MaxAuthTries")))
	}

	if effective(cfg, "X11Forwarding", "no") == "yes" {
		out = append(out, model.NewFinding("ssh.x11forwarding", "SSH X11 forwarding is enabled",
			model.SeverityLow, model.SourceSSH, model.RemediationAuto,
			model.WithDescription("While you are connected with X11 forwarding, a program on this "+
				"server can reach your desktop. A server without a screen rarely needs it."),
			model.WithHowToFix("Set `X11Forwarding no` unless you run graphical programs over SSH."),
			configFor(cfg, path, "X11Forwarding")))
	}

	// sshd's default is 120 seconds, so this fires on an untouched config. 0
	// means no limit.
	grace := effective(cfg, "LoginGraceTime", "120")
	if secs, ok := parseSSHDuration(grace); ok && (secs == 0 || secs > 60) {
		out = append(out, model.NewFinding("ssh.logingracetime", "SSH keeps unauthenticated connections open too long",
			model.SeverityLow, model.SourceSSH, model.RemediationAuto,
			model.WithDescription("LoginGraceTime is how long sshd waits for a client to log in. If "+
				"it is long or unlimited, bots can hold many connections open without logging in, "+
				"and new logins may be refused."),
			model.WithHowToFix("Set `LoginGraceTime 60` or lower."),
			model.WithEvidence("value", grace), configFor(cfg, path, "LoginGraceTime")))
	}

	if v := effective(cfg, "GatewayPorts", "no"); v == "yes" || v == "clientspecified" {
		out = append(out, model.NewFinding("ssh.gatewayports", "SSH exposes remote-forwarded ports to the network",
			model.SeverityMedium, model.SourceSSH, model.RemediationReview,
			model.WithDescription("With GatewayPorts on, a port forwarded with `ssh -R` can listen "+
				"on every network interface. Anyone who can reach this host can then use the tunnel "+
				"and the service behind it."),
			model.WithHowToFix("Set `GatewayPorts no` so forwarded ports listen on this host only. "+
				"If a tunnel must be public, put a reverse proxy with a login in front of it."),
			model.WithEvidence("value", v), configFor(cfg, path, "GatewayPorts")))
	}

	if effective(cfg, "HostbasedAuthentication", "no") == "yes" {
		out = append(out, model.NewFinding("ssh.hostbasedauth", "SSH lets users log in because "+
			"another host vouches for them",
			model.SeverityMedium, model.SourceSSH, model.RemediationReview,
			model.WithDescription("Host-based authentication accepts a login because of the machine "+
				"it comes from, with no password or key from the user. If an attacker takes over one "+
				"trusted machine, they can log in here too."),
			model.WithHowToFix("Set `HostbasedAuthentication no` and give each user an SSH key."),
			configFor(cfg, path, "HostbasedAuthentication")))
	}

	if effective(cfg, "PermitUserEnvironment", "no") == "yes" {
		out = append(out, model.NewFinding("ssh.permituserenvironment", "SSH users can set "+
			"environment variables for their sessions",
			model.SeverityMedium, model.SourceSSH, model.RemediationReview,
			model.WithDescription("PermitUserEnvironment lets an account set environment variables "+
				"from ~/.ssh/environment and authorized_keys. Some variables, such as LD_PRELOAD, "+
				"change which code runs at login and can bypass restrictions on the account."),
			model.WithHowToFix("Set `PermitUserEnvironment no` unless something you use to log in "+
				"depends on it."),
			configFor(cfg, path, "PermitUserEnvironment")))
	}

	if effective(cfg, "PermitTunnel", "no") != "no" {
		out = append(out, model.NewFinding("ssh.permittunnel", "SSH users can create VPN tunnels",
			model.SeverityMedium, model.SourceSSH, model.RemediationReview,
			model.WithDescription("PermitTunnel lets a logged-in user create a virtual network "+
				"device (tun/tap) and send any traffic through this server into networks it can "+
				"reach."),
			model.WithHowToFix("Set `PermitTunnel no` unless you run a VPN over SSH on this server."),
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
		{"ssh.allowtcpforwarding", "AllowTcpForwarding", "no", "yes", "SSH users can forward TCP " +
			"connections", "A " +
			"logged-in user can reach other machines and services through this server, including " +
			"ones that are not open to the internet.", model.SeverityMedium, model.RemediationReview, func(v string) bool { return v != "no" }},
		{"ssh.clientalivecountmax", "ClientAliveCountMax", "2", "3", "SSH waits too long for a " +
			"client that stopped answering", "ClientAliveCountMax " +
			"is how many checks in a row a client may miss before sshd drops it. A lower number " +
			"closes abandoned sessions sooner.", model.SeverityLow, model.RemediationAuto, func(v string) bool { return atoiDefault(v, 3) > 2 }},
		{"ssh.clientaliveinterval", "ClientAliveInterval", "300", "0", "SSH does not check whether " +
			"idle clients are still there", "Without " +
			"ClientAliveInterval, a session whose client has gone can stay open for a long time and " +
			"looks the same as one in use.", model.SeverityLow, model.RemediationAuto, func(v string) bool {
			secs, ok := parseSSHDuration(v)
			return !ok || secs == 0 || secs > 300
		}},
		{"ssh.fingerprinthash", "FingerprintHash", "sha256", "sha256", "SSH does not use SHA-256 for " +
			"key fingerprints", "A " +
			"fingerprint lets you check that a key is the one you expect. MD5 fingerprints are " +
			"weaker, and current SSH clients show SHA-256.", model.SeverityLow, model.RemediationAuto, func(v string) bool { return v != "sha256" }},
		{"ssh.ignorerhosts", "IgnoreRhosts", "yes", "yes", "SSH may accept old rhosts trust files", "An " +
			".rhosts file lets a user log in because of the machine they come from. It is an old " +
			"method that needs no password or key from the user.", model.SeverityMedium, model.RemediationAuto, func(v string) bool { return v != "yes" }},
		{"ssh.loglevel", "LogLevel", "verbose", "info", "SSH does not log the keys it refuses", "At " +
			"the VERBOSE level, sshd also logs the fingerprint of each key it refuses. That helps " +
			"you see who tried to log in.", model.SeverityLow, model.RemediationAuto, func(v string) bool { return v != "verbose" }},
		{"ssh.maxsessions", "MaxSessions", "2", "10", "One SSH connection can open many sessions", "Each " +
			"connection can hold up to MaxSessions sessions. A high limit lets one stolen connection " +
			"open more shells and use more of the server.", model.SeverityLow, model.RemediationReview, func(v string) bool { return atoiDefault(v, 10) > 2 }},
		{"ssh.printlastlog", "PrintLastLog", "yes", "yes", "SSH does not show the previous login", "If " +
			"the previous login is shown, users can notice a login they did not make.", model.SeverityLow, model.RemediationAuto, func(v string) bool { return v != "yes" }},
		{"ssh.strictmodes", "StrictModes", "yes", "yes", "SSH does not check who can change login " +
			"files", "With " +
			"StrictModes off, sshd accepts keys and login files that other users can change. Another " +
			"user could add their own key and log in as that account.", model.SeverityMedium, model.RemediationAuto, func(v string) bool { return v != "yes" }},
		{"ssh.tcpkeepalive", "TCPKeepAlive", "no", "yes", "SSH relies on TCP keepalive packets that " +
			"can be forged", "Anyone " +
			"on the network path can forge a TCP keepalive, so it does not prove the client is still " +
			"there. ClientAliveInterval does the same check inside the encrypted connection.", model.SeverityLow, model.RemediationAuto, func(v string) bool { return v != "no" }},
		{"ssh.usedns", "UseDNS", "no", "no", "SSH looks up the client's host name at login", "sshd asks DNS " +
			"for the client's host name during login. If DNS is slow or down, logins stall.", model.SeverityLow, model.RemediationAuto, func(v string) bool { return v != "no" }},
		{"ssh.allowagentforwarding", "AllowAgentForwarding", "no", "yes", "SSH users can forward " +
			"their SSH agent", "While " +
			"a user is connected with agent forwarding, root on this server can use their SSH keys " +
			"to log in to other machines.", model.SeverityMedium, model.RemediationReview, func(v string) bool { return v != "no" }},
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
		out = append(out, model.NewFinding("ssh.kbdinteractive", "SSH still accepts passwords at an "+
			"interactive prompt",
			model.SeverityMedium, model.SourceSSH, model.RemediationReview,
			model.WithDescription("PasswordAuthentication is off, but keyboard-interactive "+
				"authentication is on. On most systems it asks for the same password, so bots can "+
				"still try to guess it."),
			model.WithHowToFix("Set `KbdInteractiveAuthentication no`. One-time codes (2FA) use the "+
				"same method, so leave it on if your logins ask for one."),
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
