package firewall

import (
	"context"
	"sort"
	"strconv"
	"strings"

	"github.com/seolcu/hostveil/internal/platform"
)

// FirewalldView is what firewalld does with inbound TCP to a port on the default
// zone, in the order firewalld applies it: rich rules with a negative priority,
// the zone's ports and services, the other rich rules, then the zone's target.
//
// Anything it cannot interpret that might open a port makes the view unclear, and
// an unclear view blocks nothing, because a wrong "blocked" would hide an
// exposure.
type FirewalldView struct {
	Active bool
	// Zone is the default zone, where a rule must go to apply to the host's own
	// interfaces.
	Zone string

	targetAccept bool
	open         []portRange
	rules        []richRule
	unclear      bool
}

type portRange struct{ lo, hi int }

func (p portRange) has(port int) bool { return port >= p.lo && port <= p.hi }

// richRule is a rich rule for one port or port range.
type richRule struct {
	priority int
	ports    portRange
	accept   bool
}

// dockerZone is the zone Docker binds its bridges to. Its traffic comes from
// containers on this host.
const dockerZone = "docker"

// ReadFirewalld reads the default zone. A firewalld that is not running or does
// not answer gives a view that blocks nothing.
func ReadFirewalld(ctx context.Context, r platform.CommandRunner) FirewalldView {
	var v FirewalldView
	if !platform.Has(r, "firewall-cmd") {
		return v
	}
	if _, err := r.Run(ctx, "firewall-cmd", "--state"); err != nil {
		return v
	}
	zone, err := r.Run(ctx, "firewall-cmd", "--get-default-zone")
	if err != nil || strings.TrimSpace(string(zone)) == "" {
		return v
	}
	v.Zone = strings.TrimSpace(string(zone))
	all, err := r.Run(ctx, "firewall-cmd", "--zone="+v.Zone, "--list-all")
	if err != nil {
		return v
	}
	v.Active = true
	services := v.parseListAll(string(all))
	for _, s := range services {
		info, err := r.Run(ctx, "firewall-cmd", "--info-service="+s)
		if err != nil {
			v.unclear = true
			continue
		}
		v.parseService(string(info))
	}
	if active, err := r.Run(ctx, "firewall-cmd", "--get-active-zones"); err != nil {
		v.unclear = true
	} else if otherActiveZones(string(active), v.Zone) {
		v.unclear = true
	}
	return v
}

// Blocks reports whether inbound TCP to port is refused for both address
// families.
func (v FirewalldView) Blocks(port int) bool {
	if !v.Active || v.unclear {
		return false
	}
	rules := append([]richRule(nil), v.rules...)
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].priority < rules[j].priority })
	for _, r := range rules {
		if r.priority < 0 && r.ports.has(port) {
			return !r.accept
		}
	}
	for _, p := range v.open {
		if p.has(port) {
			return false
		}
	}
	for _, r := range rules {
		if r.priority >= 0 && r.ports.has(port) {
			return !r.accept
		}
	}
	return !v.targetAccept
}

// parseListAll reads `firewall-cmd --zone=Z --list-all` and returns the services
// it names.
func (v *FirewalldView) parseListAll(out string) []string {
	var services []string
	inRich := false
	for _, line := range strings.Split(out, "\n") {
		if inRich && strings.HasPrefix(line, "\t") {
			if r, ok := parseRichRule(strings.TrimSpace(line)); ok {
				v.rules = append(v.rules, r)
			} else {
				v.unclear = true
			}
			continue
		}
		inRich = false
		key, val, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "target":
			v.targetAccept = strings.EqualFold(val, "ACCEPT")
		case "services":
			services = strings.Fields(val)
		case "ports":
			v.addPorts(val)
		case "protocols", "sources", "source-ports", "forward-ports":
			// Each of these can admit traffic without naming a port.
			if val != "" {
				v.unclear = true
			}
		case "rich rules":
			inRich = true
		}
	}
	return services
}

// parseService reads the ports of `firewall-cmd --info-service=S`.
func (v *FirewalldView) parseService(out string) {
	for _, line := range strings.Split(out, "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "ports":
			v.addPorts(val)
		case "protocols", "source-ports", "includes":
			if val != "" {
				v.unclear = true
			}
		}
	}
}

// addPorts reads "22/tcp 8080-8090/tcp 53/udp" and keeps TCP.
func (v *FirewalldView) addPorts(val string) {
	for _, f := range strings.Fields(val) {
		spec, proto, _ := strings.Cut(f, "/")
		if proto != "tcp" {
			continue
		}
		if p, ok := parsePortRange(spec); ok {
			v.open = append(v.open, p)
		} else {
			v.unclear = true
		}
	}
}

func parsePortRange(spec string) (portRange, bool) {
	lo, hi, isRange := strings.Cut(spec, "-")
	a, err := strconv.Atoi(lo)
	if err != nil {
		return portRange{}, false
	}
	if !isRange {
		return portRange{a, a}, true
	}
	b, err := strconv.Atoi(hi)
	if err != nil || b < a {
		return portRange{}, false
	}
	return portRange{a, b}, true
}

// parseRichRule reads a rich rule that decides a port by itself:
//
//	rule priority="-100" port port="6379" protocol="tcp" reject
//	rule family="ipv4" port port="8080-8090" protocol="tcp" accept
//
// Any other element makes it unreadable. A rule with a family covers only one of
// the two, so it is read only when it accepts, which can never make a port look
// closed.
func parseRichRule(rule string) (richRule, bool) {
	var r richRule
	fields := strings.Fields(rule)
	if len(fields) < 2 || fields[0] != "rule" {
		return r, false
	}
	family, port, proto := "", "", ""
	action := ""
	for i := 1; i < len(fields); i++ {
		f := fields[i]
		k, val, hasVal := strings.Cut(f, "=")
		val = strings.Trim(val, `"`)
		switch {
		case hasVal && k == "priority":
			p, err := strconv.Atoi(val)
			if err != nil {
				return r, false
			}
			r.priority = p
		case hasVal && k == "family":
			family = val
		case f == "port":
		case hasVal && k == "port":
			port = val
		case hasVal && k == "protocol":
			proto = val
		case f == "accept" || f == "reject" || f == "drop":
			if action != "" || i != len(fields)-1 {
				return r, false
			}
			action = f
		default:
			return r, false
		}
	}
	if port == "" || proto != "tcp" || action == "" {
		return r, false
	}
	pr, ok := parsePortRange(port)
	if !ok {
		return r, false
	}
	r.ports, r.accept = pr, action == "accept"
	if family != "" && !r.accept {
		return r, false
	}
	return r, true
}

// otherActiveZones reports whether any zone other than def and Docker's has
// interfaces or sources bound to it. That zone decides its own traffic.
func otherActiveZones(out, def string) bool {
	zone := ""
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			zone, _, _ = strings.Cut(strings.TrimSpace(line), " ")
			continue
		}
		if zone != def && zone != dockerZone {
			return true
		}
	}
	return false
}

// Shield is the running host firewall as the ports checker asks it about one
// exposed port.
type Shield struct {
	// Name is "ufw" or "firewalld", or empty when neither is running and
	// readable.
	Name string
	Zone string
	ufw  UFWView
	fwd  FirewalldView
}

// ReadShield asks ufw first and firewalld second, as Probe does.
func ReadShield(ctx context.Context, r platform.CommandRunner) Shield {
	if u := ReadUFW(ctx, r); u.Active {
		return Shield{Name: "ufw", ufw: u}
	}
	if f := ReadFirewalld(ctx, r); f.Active {
		return Shield{Name: "firewalld", Zone: f.Zone, fwd: f}
	}
	return Shield{}
}

// Blocks reports whether the running firewall refuses inbound TCP to port.
func (s Shield) Blocks(port int) bool {
	switch s.Name {
	case "ufw":
		return s.ufw.Blocks(port)
	case "firewalld":
		return s.fwd.Blocks(port)
	}
	return false
}
