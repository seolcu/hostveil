// Package agent implements a checker for self-hosted AI agent runtimes such
// as OpenClaw and Hermes Agent. Each runs a network gateway and keeps API
// keys on disk in a user's home; misconfigured, the failure mode is
// unauthenticated remote code execution as a real account.
//
// The scope is narrow. These projects ship their own config
// auditors, which cover their settings far more thoroughly than Hostveil
// could sustain across two fast-moving upstream schemas. What they cannot see
// is the host: whether the gateway is *actually* listening on a reachable
// address, whether a firewall is standing behind it, whether the credential
// file is readable by everyone with an account. That is what this checker
// judges, plus a small set of stable, unambiguous config keys where the
// insecure value has no legitimate reading.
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
	return &Checker{PasswdPath: "/etc/passwd", Runtimes: defaultRuntimes()}
}

// Source identifies the agent domain.
func (*Checker) Source() model.Source { return model.SourceAgent }

// Available probes for an agent installation. The ability to look is
// not enough.
//
// The failure modes are kept distinct. An unreadable /etc/passwd
// means we could not look, a home we cannot enter means we could not look
// *there*, and a host with no runtime installed means there was nothing to
// find. All three skip the domain, but conflating them would let "I couldn't
// look" pass for "nothing there". The domain is skipped because a host that has never installed an agent should not collect a
// free perfect score for a domain that never applied.
//
// The middle one is why the unreadable list is read here. On a multi-user host scanned without root, every other account's
// home denies entry, so reporting absence would tell an operator there is no
// agent runtime while one runs behind a wide-open gateway two accounts over,
// and would say nothing about sudo, the one thing that would show it.
func (c *Checker) Available(_ context.Context, _ platform.Env) (bool, string) {
	// Same distinction, one level up. homes() reads /etc/passwd and keeps uid
	// 0 and 1000..65533, which is the Linux convention. macOS ships an
	// /etc/passwd too and its user accounts start at 501, so the walk finds
	// only /var/root and installs() reports nothing found: "no agent runtime
	// here" about a host whose /Users was never opened. That is the reading
	// this function's own comment above says it exists to prevent, defeated
	// by a passwd file that does not describe the host.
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
	// cfgMissing is a runtime installed but never configured. It is not a
	// blind spot (there is nothing to read) and for a key with a
	// documented Unset default it is a complete answer.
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

	// A missing or failing `ss` is not partial coverage: the config is the
	// authoritative statement of what the operator asked for, and the listener
	// only corroborates it and sharpens the severity. Losing a confidence
	// booster is not losing ground.
	listeners, _ := platform.Listeners(ctx, env.Runner)

	var findings []model.Finding
	var reasons []string
	needSudo := false
	// Coverage counts configs we needed to read. An install
	// that has no config file yet is not ground we failed to cover, and
	// counting it would understate the fraction for no reason.
	covered, total := 0, 0

	for _, in := range found {
		s := scan{in: in}

		if rel := in.rt.EnvFile; rel != "" {
			safe := make([]string, 0, len(in.rt.EnvOverrides))
			for _, v := range in.rt.EnvOverrides {
				safe = append(safe, v)
			}
			if ef, err := loadEnvFile(in.path(rel), safe); err == nil {
				s.env, s.envKnown = ef, true
			}
		}

		// The registry supplies the relative path, but everything under the
		// home is the account's to shape, so the read must not follow a
		// symlink, block on a FIFO, or swallow something unbounded.
		b, err := platform.ReadFileNoFollow(in.path(in.rt.Config), maxAgentFileBytes)
		switch {
		case err != nil && os.IsNotExist(err):
			// Installed but never configured. Nothing to read, nothing lost.
			s.cfgMissing = true
		case err != nil:
			total++
			needSudo = true
			reasons = append(reasons, fmt.Sprintf("cannot read %s config for %s", in.rt.Display, in.user.Name))
		default:
			total++
			cfg, derr := decodeConfig(b, in.rt.Format)
			if derr != nil {
				// An unparseable config is our blind spot, so it degrades coverage without inventing a finding.
				reasons = append(reasons, fmt.Sprintf("cannot parse %s config for %s", in.rt.Display, in.user.Name))
			} else {
				s.cfg, s.cfgKnown = cfg, true
				covered++
			}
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
		reason := strings.Join(reasons, "; ")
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

// modeFindings flags registry paths whose permissions are looser than the
// runtime's own hardened baseline.
//
// Lstat, never Stat. These paths belong to the account being audited, and a
// finding here carries an Auto chmod fix: following a symlink would let any
// user point their "config file" at /etc/passwd, collect a finding about its
// 0644 mode, and have root tighten it for them, which on /etc/passwd is a
// host-wide denial of service. A symlink or any other non-regular file is not
// the layout the registry describes, so it is skipped.
func modeFindings(s scan) (out []model.Finding, reasons []string, needSudo bool) {
	for _, rule := range s.in.rt.Modes {
		path := s.in.path(rule.Rel)
		fi, err := os.Lstat(path)
		if err != nil {
			continue // a path the user never created is not a finding
		}
		if fi.IsDir() != rule.Dir {
			continue // the layout is not what the registry describes; do not guess
		}
		if !rule.Dir && !fi.Mode().IsRegular() {
			continue // a symlink, FIFO, or device is not the registry's layout
		}
		perm := fi.Mode().Perm()
		if perm&^rule.Max == 0 {
			continue
		}

		var keys []string
		if rule.Secret && !rule.Dir {
			// "Secrets live in a secrets file" is the design.
			// The finding is only meaningful once we know real credentials are
			// in there *and* the file is readable beyond its owner.
			var rerr error
			keys, rerr = secretKeysIn(s, path)
			if rerr != nil {
				if !os.IsNotExist(rerr) {
					reasons = append(reasons, fmt.Sprintf("cannot read %s credentials file %s for %s", s.in.rt.Display, rule.Rel, s.in.user.Name))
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
			// The path is part of the subject: two rules under one install
			// are two distinct problems and must not collapse into one Key.
			model.WithService(s.in.subject() + ":" + rule.Rel),
			model.WithDescription(desc),
			model.WithHowToFix(fmt.Sprintf("Tighten it to %#o, e.g. `chmod %#o %s`. Upstream ships this path at %#o; if a service account reads it via group permissions, give that account its own copy instead of widening this one.", rule.Max, rule.Max, path, rule.Max)),
			model.WithEvidence("files", fmt.Sprintf("%s (%#o)", path, perm)),
			// The machine-readable twin of "files", in the shape the mode fix
			// expects. Parsing paths back out of the human string breaks on
			// any path containing ", " or " (". A single path needs no
			// separator, but it is read back with PathListSeparator.
			model.WithEvidence("paths", path),
			model.WithEvidence("root", s.in.user.Home),
			model.WithEvidence("expected", fmt.Sprintf("%#o", rule.Max)),
		}
		if len(keys) > 0 {
			// Names only. The values are the thing being protected, and
			// evidence is rendered by every UI and persisted to disk.
			opts = append(opts, model.WithEvidence("keys", strings.Join(keys, model.EvidenceSeparator)))
		}
		out = append(out, model.NewFinding(id, title, sev, model.SourceAgent, model.RemediationAuto, opts...))
	}
	return out, reasons, needSudo
}

// secretKeysIn returns the credential-named keys carrying a literal value in
// a KEY=value file, reusing the already-parsed env file when it is the same
// path.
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
// bind, corroborated by what the host is listening on.
// The firewall used to be probed for this and handed in. It stopped being
// read when the severity levels merged (blast radius and confidence are not
// urgency, so a reachable gateway behind a firewall is the same level as one
// without) and the parameter outlived the use by long enough that the
// comment at the call site still described it as required.
//
// What that cost was not a wrong answer, it was work: producing the argument
// meant running up to four firewall binaries on every scan of every host and
// throwing the result away. Nothing failed, so nothing said so.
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

	// Resolve the bind: config first, then the documented default, then any
	// environment override. An empty result means "we cannot tell", which is
	// different from "loopback": we fall back to the listener.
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

	// The firewall decides how bad it is, never whether it is true. An
	// observed listener with no firewall behind it is reachable now, today,
	// and so, on the urgency scale, is a gateway bound to a routable address
	// with a firewall in front of it that the operator may have opened. Both
	// are High; what the firewall status changes is the confidence, which
	// rides in the evidence.
	sev := model.SeverityHigh

	// The bind can be rewritten only where Hostveil can edit it: a JSON5
	// config that sets the key itself, with no environment override on top.
	// Anywhere else (a default, an env var, a listener seen but not
	// configured) there is no line to change, and the finding says so.
	rebind := []model.FindingOption{}
	rebindable := s.cfgKnown && s.in.rt.Format == FormatJSON5 && bindExposed &&
		lookupString(s.cfg, gw.BindKey) == bind && len(gw.LoopbackOnly) > 0
	if rebindable {
		rebind = append(rebind,
			model.WithEvidence("config", s.in.path(s.in.rt.Config)),
			model.WithEvidence("root", s.in.user.Home),
			model.WithEvidence("set", assignment(gw.BindKey, gw.LoopbackOnly[0])))
	} else {
		rebind = append(rebind, model.WithWhyNoFix("Hostveil can rebind a gateway only in a config file that sets the bind itself; this one's address comes from a default, an environment variable or the process's own flags."))
	}
	gatewayKind := model.RemediationManual
	if rebindable {
		gatewayKind = model.RemediationReview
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
		sev, model.SourceAgent, gatewayKind, opts...)}

	// Authentication is only judged once the gateway is exposed.
	// Every one of these runtimes treats "no auth on loopback" as a
	// legitimate single-user default, so flagging it would put a High on
	// a correct install: a score you could not improve by doing everything
	// right.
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

// listenerOnlyFindings reports a ListenerOnly gateway from what the host is
// listening on: every non-loopback socket held by one of the runtime's own
// binaries, on any port, since the port is a flag Hostveil never sees.
//
// ss names the owning process only for a scan that can see it (a non-root
// scan of another account's process reports none) and an unnamed listener is
// not attributed. That is the direction to fail in: naming it would put an
// agent finding on whatever else answers on the port.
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
	// One finding, however many sockets: the finding's key is the runtime
	// and its owner, and the remedy is the same restart for all of them.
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

// matchListener finds a non-loopback listener for the gateway.
//
// The port is the only trigger. A process name never matches on its own,
// however tempting it is as a way to catch a gateway moved to a port we could
// not read: these runtimes are reported by ss under whatever interpreter runs
// them (python3, node, uvicorn) and matching those would attribute any
// unrelated Python or Node service on the host to an agent gateway. The
// default port is always known, so the fallback bought very little and cost a
// false positive on some of the most common process names there are.
//
// ProcNames is still used, for what it is good for: when several
// listeners share the port, prefer the one the runtime plausibly owns, so the
// evidence names a useful process.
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

// dangerFindings applies the runtime's danger-key table. Rules sharing an ID
// are collapsed into one finding listing every key that tripped it, so an
// operator sees one problem once.
func dangerFindings(s scan) []model.Finding {
	type hit struct {
		rules []DangerRule
	}
	byID := map[string]*hit{}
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
		if h, seen := byID[dr.ID]; seen {
			h.rules = append(h.rules, dr)
			continue
		}
		byID[dr.ID] = &hit{rules: []DangerRule{dr}}
		order = append(order, dr.ID)
	}

	out := make([]model.Finding, 0, len(order))
	for _, id := range order {
		h := byID[id]
		first := h.rules[0]
		keys := make([]string, 0, len(h.rules))
		var defaulted []string
		for _, r := range h.rules {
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
		kind, primary, alt := remediation(s.in.rt, h.rules)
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
