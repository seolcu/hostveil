// Package agent checks self-hosted AI agent runtimes such as OpenClaw and Hermes
// Agent, whose network gateways can run commands as a real account.
//
// The runtimes ship auditors for their own settings. This checker covers what
// they cannot see from the host (what is listening, which files other accounts
// can read) and a few config keys whose insecure value has no legitimate use.
package agent

import (
	"context"
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// Checker reports insecure self-hosted agent runtime deployments.
type Checker struct {
	// PasswdPath and Runtimes are overridable for tests.
	PasswdPath string
	Runtimes   []Runtime
}

// New returns an agent checker with the shipped runtime registry.
func New() *Checker {
	return &Checker{PasswdPath: "/etc/passwd", Runtimes: DefaultRuntimes()}
}

// Source identifies the agent domain.
func (*Checker) Source() model.Source { return model.SourceAgent }

// Available reports whether any runtime is installed. An unreadable /etc/passwd,
// a home that cannot be entered and a host with no runtime all skip the domain,
// but each has its own reason, so a non-root scan is told to use sudo and is not
// told there is no agent here.
func (c *Checker) Available(_ context.Context, _ platform.Env) (bool, string) {
	// macOS has an /etc/passwd whose user accounts start at UID 501, so
	// homes() would find none of them.
	if ok, why := platform.AuditableOS(); !ok {
		return false, why + ", where " + c.PasswdPath + " does not list the home directories"
	}
	hs, err := homes(c.PasswdPath)
	if err != nil {
		return false, "cannot read " + c.PasswdPath + " to locate home directories"
	}
	found, unreadable := installs(hs, c.Runtimes)
	if len(found) > 0 {
		return true, ""
	}
	if len(unreadable) > 0 {
		sort.Strings(unreadable)
		return false, "cannot read home directories (" + strings.Join(unreadable, ", ") +
			"); re-run with sudo to scan them for agent runtimes"
	}
	names := make([]string, 0, len(c.Runtimes))
	for _, rt := range c.Runtimes {
		names = append(names, rt.Display)
	}
	return false, "no self-hosted agent runtime found (" + strings.Join(names, ", ") + ")"
}

// scan is one runtime installation plus whatever we managed to read of it.
type scan struct {
	in       install
	cfg      map[string]any
	cfgKnown bool
	// cfgMissing is a runtime installed but never configured. That is not a
	// blind spot, and a key with a documented Unset default still has an answer.
	cfgMissing bool
	env        envFile
	envKnown   bool
}

// Check audits every discovered runtime installation.
func (c *Checker) Check(ctx context.Context, env platform.Env) ([]model.Finding, error) {
	hs, err := homes(c.PasswdPath)
	if err != nil {
		return nil, err
	}
	found, unreadableHomes := installs(hs, c.Runtimes)

	// A failing `ss` is not partial coverage: the listener only corroborates
	// the configured bind.
	listeners, _ := platform.Listeners(ctx, env.Runner)

	var findings []model.Finding
	var reasons []string
	needSudo := false
	// Counts configs that exist. An install without one is not a gap.
	covered, total := 0, 0

	for _, in := range found {
		s := scan{in: in}
		var envErr error

		if rel := in.rt.EnvFile; rel != "" {
			safe := make([]string, 0, len(in.rt.EnvOverrides))
			for _, v := range in.rt.EnvOverrides {
				safe = append(safe, v)
			}
			var ef envFile
			if ef, envErr = loadEnvFile(in.path(rel), safe); envErr == nil {
				s.env, s.envKnown = ef, true
			}
		}

		// The account controls everything under its home, so the read must not
		// follow a symlink, block on a FIFO or be unbounded.
		b, err := platform.ReadFileNoFollow(in.path(in.rt.Config), maxAgentFileBytes)
		switch {
		case err != nil && os.IsNotExist(err):
			s.cfgMissing = true
		case err != nil:
			total++
			needSudo = true
			reasons = append(reasons, fmt.Sprintf("cannot read %s config for %s", in.rt.Display, in.user.Name))
		default:
			total++
			cfg, derr := decodeConfig(b, in.rt.Format)
			if derr != nil {
				reasons = append(reasons, fmt.Sprintf("cannot parse %s config for %s", in.rt.Display, in.user.Name))
			} else {
				s.cfg, s.cfgKnown = cfg, true
				covered++
			}
		}

		// The environment can override the gateway's bind. An unreadable config
		// already reports this install.
		if envErr != nil && !os.IsNotExist(envErr) && (s.cfgKnown || s.cfgMissing) {
			needSudo = needSudo || os.IsPermission(envErr)
			reasons = append(reasons, unreadCredentials(in, in.rt.EnvFile))
		}

		modeFs, modeReasons, modeSudo := modeFindings(s)
		findings = append(findings, modeFs...)
		reasons = append(reasons, modeReasons...)
		needSudo = needSudo || modeSudo
		findings = append(findings, gatewayFindings(s, listeners)...)
		if s.cfgKnown || s.cfgMissing {
			findings = append(findings, dangerFindings(s)...)
		}
	}

	for _, h := range unreadableHomes {
		needSudo = true
		reasons = append(reasons, "cannot read home directory "+h)
	}
	if len(reasons) > 0 {
		sort.Strings(reasons)
		reason := strings.Join(slices.Compact(reasons), "; ")
		if needSudo {
			reason += "; re-run with sudo for full coverage"
		}
		return findings, &check.PartialError{
			Reason:  reason,
			Covered: covered,
			Total:   total,
		}
	}
	return findings, nil
}

func unreadCredentials(in install, rel string) string {
	return fmt.Sprintf("cannot read %s credentials file %s for %s", in.rt.Display, rel, in.user.Name)
}

// modeFindings flags registry paths whose permissions are looser than the
// runtime's own baseline.
//
// Lstat, never Stat: the audited account owns these paths and the finding
// carries an Auto chmod fix, so following a symlink to /etc/passwd would have
// root tighten the password database and break every login.
func modeFindings(s scan) (out []model.Finding, reasons []string, needSudo bool) {
	for _, rule := range s.in.rt.Modes {
		path := s.in.path(rule.Rel)
		fi, err := os.Lstat(path)
		if err != nil {
			continue // a path the user never created is not a finding
		}
		if fi.IsDir() != rule.Dir {
			continue // not the layout the registry describes
		}
		if !rule.Dir && !fi.Mode().IsRegular() {
			continue // a symlink, FIFO or device
		}
		perm := fi.Mode().Perm()
		if perm&^rule.Max == 0 {
			continue
		}

		var keys []string
		if rule.Secret && !rule.Dir {
			// Only a finding when the file holds literal credentials.
			var rerr error
			keys, rerr = secretKeysIn(s, path)
			if rerr != nil {
				if !os.IsNotExist(rerr) {
					reasons = append(reasons, unreadCredentials(s.in, rule.Rel))
					if !strings.Contains(rerr.Error(), "parsing") {
						needSudo = true
					}
				}
				continue
			}
			if len(keys) == 0 {
				continue
			}
		}

		id, title, desc := "agent.config-perms",
			s.in.rt.Display+" configuration is readable beyond its owner",
			"This file configures an agent that can run commands and hold credentials. Any account able to read it learns how the agent is set up; any account able to write it can retarget the agent."
		sev := model.SeverityMedium
		if rule.Secret {
			id, sev = "agent.secret-exposed", model.SeverityHigh
			title = s.in.rt.Display + " credentials are readable beyond their owner"
			desc = "This path holds the API keys the agent authenticates with. Every account on this host can read it, so any of them (or anything running as them) can take those keys and spend, read, or act with them elsewhere."
		}

		opts := []model.FindingOption{
			// The path is in the subject so two paths under one install keep
			// distinct Keys.
			model.WithService(s.in.subject() + ":" + rule.Rel),
			model.WithDescription(desc),
			model.WithHowToFix(fmt.Sprintf("Tighten it to %#o, e.g. `chmod %#o %s`. Upstream ships this path at %#o; if a service account reads it via group permissions, give that account its own copy instead of widening this one.", rule.Max, rule.Max, path, rule.Max)),
			model.WithEvidence("files", fmt.Sprintf("%s (%#o)", path, perm)),
			// The mode fix reads "paths": a path may contain the ", " or " ("
			// that "files" uses.
			model.WithEvidence("paths", path),
			model.WithEvidence("root", s.in.user.Home),
			model.WithEvidence("expected", fmt.Sprintf("%#o", rule.Max)),
		}
		if len(keys) > 0 {
			// Names only. Evidence is shown in every UI and written to disk.
			opts = append(opts, model.WithEvidence("keys", strings.Join(keys, model.EvidenceSeparator)))
		}
		out = append(out, model.NewFinding(id, title, sev, model.SourceAgent, model.RemediationAuto, opts...))
	}
	return out, reasons, needSudo
}

// secretKeysIn returns the credential-named keys that carry a literal value in
// the file at path.
func secretKeysIn(s scan, path string) ([]string, error) {
	if s.envKnown && s.in.rt.EnvFile != "" && path == s.in.path(s.in.rt.EnvFile) {
		return s.env.SecretKeys, nil
	}
	if strings.HasSuffix(path, ".yaml") || strings.HasSuffix(path, ".yml") {
		return yamlSecretKeys(path)
	}
	ef, err := loadEnvFile(path, nil)
	if err != nil {
		return nil, err
	}
	return ef.SecretKeys, nil
}

// gatewayFindings judges the runtime's network exposure from its configured
// bind and from what the host is listening on.
func gatewayFindings(s scan, listeners []platform.Listener) []model.Finding {
	gw := s.in.rt.Gateway
	if gw.ListenerOnly {
		return listenerOnlyFindings(s, listeners)
	}
	if gw.BindKey == "" {
		return nil
	}

	port := gw.DefaultPort
	if s.cfgKnown && gw.PortKey != "" {
		if v := lookupString(s.cfg, gw.PortKey); v != "" {
			if p, err := strconv.Atoi(v); err == nil {
				port = p
			}
		}
	}

	// Config first, then the documented default, then any environment override.
	// Empty means unknown, and the listener decides.
	bind := ""
	if s.cfgKnown {
		if bind = lookupString(s.cfg, gw.BindKey); bind == "" {
			bind = gw.BindDefault
		}
	}
	if s.envKnown {
		if ev, ok := s.in.rt.EnvOverrides[gw.BindKey]; ok {
			if v := s.env.Values[ev]; v != "" {
				bind = v
			}
		}
	}
	bindExposed := bind != "" && !slices.Contains(gw.LoopbackOnly, bind)

	listener, listenerFound := matchListener(listeners, port, gw.ProcNames)
	if !bindExposed && !listenerFound {
		return nil
	}

	basis := "config"
	switch {
	case bindExposed && listenerFound:
		basis = "config+listener"
	case listenerFound:
		basis = "listener"
	}

	// The bind can be rewritten only when a JSON5 config sets the key itself
	// and no environment variable overrides it.
	var rebind []model.FindingOption
	gatewayKind := model.RemediationManual
	rebindable := s.cfgKnown && s.in.rt.Format == FormatJSON5 && bindExposed &&
		lookupString(s.cfg, gw.BindKey) == bind && len(gw.LoopbackOnly) > 0
	if rebindable {
		gatewayKind = model.RemediationReview
		rebind = append(rebind,
			model.WithEvidence("config", s.in.path(s.in.rt.Config)),
			model.WithEvidence("root", s.in.user.Home),
			model.WithEvidence("set", assignment(gw.BindKey, gw.LoopbackOnly[0])))
	} else {
		rebind = append(rebind, model.WithWhyNoFix("Hostveil can rebind a gateway only in a config file that sets the bind itself; this one's address comes from a default, an environment variable or the process's own flags."))
	}
	opts := []model.FindingOption{
		model.WithService(s.in.subject()),
		model.WithDescription("The " + s.in.rt.Display + " gateway is bound to an address reachable from the network. The gateway drives an agent that can read files and run commands, so anyone who can reach this port (and get past whatever authentication is configured) is operating the agent on this host."),
		model.WithHowToFix("Bind the gateway to loopback and reach it over an SSH tunnel or a tailnet instead of exposing the port. If it must be remote, put it behind an authenticated reverse proxy and a firewall rule that allows only the addresses you use."),
		model.WithEvidence("port", strconv.Itoa(port)),
		model.WithEvidence("basis", basis),
	}
	if bind != "" {
		opts = append(opts, model.WithEvidence("bind", bind))
	}
	if listenerFound {
		opts = append(opts, model.WithEvidence("address", listener.Addr))
		if listener.Proc != "" {
			opts = append(opts, model.WithEvidence("process", listener.Proc))
		}
	}
	opts = append(opts, rebind...)
	out := []model.Finding{model.NewFinding("agent.gateway-exposed",
		s.in.rt.Display+" gateway is reachable from the network",
		model.SeverityHigh, model.SourceAgent, gatewayKind, opts...)}

	// Auth is judged only for an exposed gateway: no auth on loopback is these
	// runtimes' documented single-user default.
	if s.cfgKnown && gw.AuthKey != "" {
		auth := lookupString(s.cfg, gw.AuthKey)
		if ev, ok := s.in.rt.EnvOverrides[gw.AuthKey]; ok && s.envKnown {
			if v := s.env.Values[ev]; v != "" {
				auth = v
			}
		}
		if slices.Contains(gw.AuthDisabled, auth) {
			shown := auth
			if shown == "" {
				shown = "(unset)"
			}
			out = append(out, model.NewFinding("agent.auth-disabled",
				s.in.rt.Display+" gateway accepts requests with no authentication",
				model.SeverityHigh, model.SourceAgent, gatewayKind,
				append(rebind,
					model.WithService(s.in.subject()),
					model.WithDescription("The gateway is reachable from the network and requires no credential to talk to. Anyone who can reach the port can drive the agent: read the files it can read, run the commands it can run, and use the API keys it holds."),
					model.WithHowToFix("Set the gateway's authentication mode to a token or password with a long random value, and bind the gateway to loopback as well; binding to loopback is the first line and authentication the second."),
					model.WithEvidence("setting", gw.AuthKey),
					model.WithEvidence("value", shown),
					model.WithEvidence("port", strconv.Itoa(port)),
				)...))
		}
	}
	return out
}

// listenerOnlyFindings reports a ListenerOnly gateway from every non-loopback
// socket held by one of the runtime's own binaries, on any port, since the port
// is a command-line flag. A non-root scan sees no process name for another
// account's socket, and an unnamed listener is not attributed.
func listenerOnlyFindings(s scan, listeners []platform.Listener) []model.Finding {
	gw := s.in.rt.Gateway
	var ports, addrs, procs []string
	for _, l := range listeners {
		if l.Loopback() || l.Proc == "" || !slices.Contains(gw.ProcNames, l.Proc) {
			continue
		}
		if p := strconv.Itoa(l.Port); !slices.Contains(ports, p) {
			ports = append(ports, p)
		}
		addrs = append(addrs, l.Addr)
		if !slices.Contains(procs, l.Proc) {
			procs = append(procs, l.Proc)
		}
	}
	if len(addrs) == 0 {
		return nil
	}
	// One finding for all sockets: one restart fixes them together.
	return []model.Finding{model.NewFinding("agent.gateway-exposed",
		s.in.rt.Display+" gateway is reachable from the network",
		model.SeverityHigh, model.SourceAgent, model.RemediationManual,
		model.WithService(s.in.subject()),
		model.WithDescription("The "+s.in.rt.Display+" web interface is listening on an address reachable from the network. It drives an agent that can read files and run commands, so anyone who can reach this port (and get past whatever authentication it was started with) is operating the agent on this host."),
		model.WithHowToFix("Restart it bound to loopback (the default, `--host 127.0.0.1`) and reach it over an SSH tunnel or a tailnet instead. If it must be remote, put it behind an authenticated reverse proxy and a firewall rule that allows only the addresses you use."),
		model.WithEvidence("port", strings.Join(ports, model.EvidenceSeparator)),
		model.WithEvidence("basis", "listener"),
		model.WithEvidence("address", strings.Join(addrs, model.EvidenceSeparator)),
		model.WithEvidence("process", strings.Join(procs, model.EvidenceSeparator)),
	)}
}

// matchListener finds a non-loopback listener for the gateway by port. A process
// name is never enough by itself, because ss reports these runtimes as python3 or
// node. ProcNames only picks which of several listeners on the port to name.
func matchListener(listeners []platform.Listener, port int, procs []string) (platform.Listener, bool) {
	var first platform.Listener
	found := false
	for _, l := range listeners {
		if l.Loopback() || l.Port != port {
			continue
		}
		if l.Proc != "" && slices.Contains(procs, l.Proc) {
			return l, true
		}
		if !found {
			first, found = l, true
		}
	}
	return first, found
}

// dangerFindings applies the runtime's danger-key table, collapsing rules that
// share an ID into one finding that lists every key.
func dangerFindings(s scan) []model.Finding {
	byID := map[string][]DangerRule{}
	var order []string

	unset := map[string]bool{}
	for _, dr := range s.in.rt.Danger {
		v, ok := lookup(s.cfg, dr.Key)
		var val string
		switch {
		case ok:
			val = scalar(v)
		case dr.Unset != "":
			val = dr.Unset
			unset[dr.Key] = true
		default:
			continue
		}
		if !slices.Contains(dr.Bad, val) {
			continue
		}
		if _, seen := byID[dr.ID]; !seen {
			order = append(order, dr.ID)
		}
		byID[dr.ID] = append(byID[dr.ID], dr)
	}

	out := make([]model.Finding, 0, len(order))
	for _, id := range order {
		rules := byID[id]
		first := rules[0]
		keys := make([]string, 0, len(rules))
		var defaulted []string
		for _, r := range rules {
			keys = append(keys, r.Key)
			if unset[r.Key] {
				defaulted = append(defaulted, r.Key+" (unset; defaults to "+r.Unset+")")
			}
		}

		opts := []model.FindingOption{
			model.WithService(s.in.subject()),
			model.WithDescription(first.Desc),
			model.WithHowToFix(first.HowToFix),
			model.WithEvidence("settings", strings.Join(keys, model.EvidenceSeparator)),
			model.WithEvidence("config", s.in.path(s.in.rt.Config)),
			model.WithEvidence("root", s.in.user.Home),
		}
		if len(defaulted) > 0 {
			opts = append(opts, model.WithEvidence("unset", strings.Join(defaulted, model.EvidenceSeparator)))
		}
		kind, primary, alt := remediation(s.in.rt, rules)
		if primary != "" {
			opts = append(opts, model.WithEvidence("set", primary))
		}
		if alt != "" {
			opts = append(opts, model.WithEvidence("set-alt", alt))
		}
		out = append(out, model.NewFinding(id, first.Title, first.Sev,
			model.SourceAgent, kind, opts...))
	}
	return out
}
