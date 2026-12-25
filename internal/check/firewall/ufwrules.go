package firewall

import (
	"context"
	"strconv"
	"strings"

	"github.com/seolcu/hostveil/internal/platform"
)

// UFWView is what `ufw status verbose` says about inbound TCP. The first rule that
// matches a port decides it, and the default policy decides the rest.
type UFWView struct {
	// Active is false when ufw is absent, stopped or unreadable.
	Active bool

	defaultDeny bool
	unclear     bool
	rules       []ufwRule
}

type ufwRule struct {
	v6     bool
	ports  func(int) bool
	action string // "allow", "limit", "deny", "reject"
}

// ReadUFW asks ufw for its rules, with the command the firewall domain also runs,
// so the scan cache answers one of them.
func ReadUFW(ctx context.Context, r platform.CommandRunner) UFWView {
	if !platform.Has(r, "ufw") {
		return UFWView{}
	}
	out, err := r.Run(ctx, "ufw", "status", "verbose")
	if err != nil {
		return UFWView{}
	}
	return parseUFWStatus(string(out))
}

// Blocks reports whether inbound TCP to port is refused for both address families.
// An allow that matches first, even for one subnet, means it is not.
func (v UFWView) Blocks(port int) bool {
	if !v.Active || v.unclear {
		return false
	}
	return v.blocks(port, false) && v.blocks(port, true)
}

func (v UFWView) blocks(port int, v6 bool) bool {
	for _, r := range v.rules {
		if r.v6 != v6 || !r.ports(port) {
			continue
		}
		return r.action == "deny" || r.action == "reject"
	}
	return v.defaultDeny
}

func parseUFWStatus(out string) UFWView {
	var v UFWView
	lower := strings.ToLower(out)
	if !strings.Contains(lower, "status: active") {
		return v
	}
	v.Active = true
	v.defaultDeny = parseUFWDefault(out) == policyDeny

	inRules := false
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "--") {
			inRules = true
			continue
		}
		if !inRules || trimmed == "" {
			continue
		}
		cols := splitColumns(trimmed)
		if len(cols) < 3 {
			low := strings.ToLower(trimmed)
			if (strings.Contains(low, "allow") || strings.Contains(low, "limit")) &&
				!strings.Contains(low, " out") && !strings.Contains(low, " fwd") {
				v.unclear = true
			}
			continue
		}
		to, action, from := cols[0], strings.ToLower(cols[1]), cols[2]
		verb, dir, _ := strings.Cut(action, " ")
		if dir != "" && dir != "in" {
			continue // FWD and OUT rules
		}
		v6 := strings.Contains(to, "(v6)") || strings.Contains(from, "(v6)")
		toClean := strings.TrimSpace(strings.Replace(to, "(v6)", "", 1))
		fromClean := strings.TrimSpace(strings.Replace(from, "(v6)", "", 1))
		if verb == "deny" || verb == "reject" {
			if !strings.EqualFold(fromClean, "anywhere") {
				continue // source-scoped deny does not block traffic from other sources
			}
		}
		match, state := portMatcher(toClean)
		switch state {
		case portMatchTCP:
			v.rules = append(v.rules, ufwRule{v6: v6, ports: match, action: verb})
		case portMatchNonTCP:
			continue
		default:
			if verb == "allow" || verb == "limit" {
				v.unclear = true
			}
		}
	}
	return v
}

// splitColumns splits ufw's table on runs of two or more spaces, which keeps
// "ALLOW IN" whole.
func splitColumns(s string) []string {
	var out []string
	for _, f := range strings.Split(s, "  ") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	// A To value that fills its column leaves one space before the action, as in
	// "80,443/tcp (Nginx Full (v6)) ALLOW IN    Anywhere (v6)".
	// A rule's comment is one more column.
	if len(out) >= 2 {
		for _, verb := range []string{"ALLOW", "LIMIT", "DENY", "REJECT"} {
			for _, dir := range []string{"IN", "OUT", "FWD"} {
				action := verb + " " + dir
				if to, ok := strings.CutSuffix(out[0], " "+action); ok {
					return append([]string{strings.TrimSpace(to), action}, out[1:]...)
				}
			}
		}
	}
	return out
}

type portMatchState int

const (
	portMatchUnclear portMatchState = iota
	portMatchTCP
	portMatchNonTCP
)

// portMatcher reads the port part of a To column: "Anywhere", "6379", "6379/tcp",
// "80,443/tcp", "6000:6007/tcp", or a rule from an app profile, which adds the
// profile's name: "22/tcp (OpenSSH)". Rules bound to an address or an interface are
// portMatchUnclear.
func portMatcher(to string) (func(int) bool, portMatchState) {
	if strings.EqualFold(to, "anywhere") {
		return func(int) bool { return true }, portMatchTCP
	}
	if ports, _, ok := strings.Cut(to, " ("); ok && strings.HasSuffix(to, ")") {
		to = ports
	}
	spec, proto, _ := strings.Cut(to, "/")
	if strings.ContainsAny(spec, " .") {
		return nil, portMatchUnclear
	}
	var ranges [][2]int
	for _, part := range strings.Split(spec, ",") {
		lo, hi, isRange := strings.Cut(part, ":")
		a, err := strconv.Atoi(lo)
		if err != nil {
			return nil, portMatchUnclear
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil {
				return nil, portMatchUnclear
			}
		}
		ranges = append(ranges, [2]int{a, b})
	}
	if proto != "" && proto != "tcp" {
		if proto == "udp" {
			return nil, portMatchNonTCP
		}
		return nil, portMatchUnclear
	}
	return func(p int) bool {
		for _, r := range ranges {
			if p >= r[0] && p <= r[1] {
				return true
			}
		}
		return false
	}, portMatchTCP
}
