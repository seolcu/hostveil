// Package sysctl audits kernel hardening parameters in /proc/sys whose safe value
// is the same on nearly every self-hosted server.
//
// net.ipv4.ip_forward is left out. Docker, WireGuard, libvirt and Kubernetes all
// need it on, and none of that can be detected from here.
package sysctl

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// Reading is one parameter's value. Present is false when this kernel does not
// have the parameter, which differs from a value of zero.
type Reading struct {
	Value   int64
	Present bool
}

// Rule audits one kernel parameter, or a few that share one remediation.
type Rule struct {
	ID    string
	Title string
	Sev   model.Severity
	Desc  string
	Keys  []string // dotted sysctl names, e.g. "kernel.kptr_restrict"
	// Want is the sysctl.d line the how-to-fix recommends. The text puts it
	// between backticks, so two lines are written as "a = 1` and `b = 1".
	Want string

	// Flagged receives the readings for Keys, in Keys order. They are positional so
	// that no rule can look up a key it does not list.
	Flagged func(vals []Reading) bool

	// Set is Want as the key=value pairs a fix writes. It names only keys this
	// rule audits: the next scan could not confirm any other, and `sysctl -w`
	// fails as a whole when one key is absent.
	Set []string
	// Remediation is Review where a safe value depends on the host's role as a
	// router, relay or multi-homed host. Unset means Auto.
	Remediation model.RemediationKind
}

// Checker reports weak kernel-parameter values.
type Checker struct {
	// Root is the /proc/sys mount to read.
	Root  string
	Rules []Rule
	// ConfDirs and ConfFile are the sysctl.d search path and the legacy single
	// file. See origin.go.
	ConfDirs []string
	ConfFile string
	// ModprobePath is Hostveil's own modprobe.d file.
	ModprobePath string
	// ModprobeDirs are the other directories modprobe reads, highest precedence
	// first. ModprobePath's own comes before them.
	ModprobeDirs []string
	// ProcModules lists the loaded modules. Empty leaves every module finding
	// Review.
	ProcModules string
	// InContainer reports whether this scan runs inside a container; nil means
	// platform.ContainerRuntime.
	InContainer func() (bool, string)
}

// New returns a sysctl checker with the default rule set.
func New() *Checker {
	return &Checker{
		Root:         "/proc/sys",
		Rules:        defaultRules(),
		ConfDirs:     defaultConfDirs(),
		ConfFile:     defaultConfFile,
		ModprobePath: "/etc/modprobe.d/99-hostveil-hardening.conf",
		ModprobeDirs: []string{"/run/modprobe.d", "/usr/local/lib/modprobe.d", "/usr/lib/modprobe.d", "/lib/modprobe.d"},
		ProcModules:  "/proc/modules",
	}
}

func (c *Checker) containerGate() (bool, string) {
	if c.InContainer != nil {
		return c.InContainer()
	}
	return platform.ContainerRuntime()
}

// The predicates the rules use. A parameter this kernel does not have is never a
// finding.

// is flags the single key when the kernel has it and it equals n.
func is(n int64) func([]Reading) bool {
	return func(v []Reading) bool { return v[0].Present && v[0].Value == n }
}

// isNot flags the single key when the kernel has it and it is anything but n.
func isNot(n int64) func([]Reading) bool {
	return func(v []Reading) bool { return v[0].Present && v[0].Value != n }
}

// below flags the single key when the kernel has it and it is under n.
func below(n int64) func([]Reading) bool {
	return func(v []Reading) bool { return v[0].Present && v[0].Value < n }
}

// anyIs flags when any key the kernel has equals n.
func anyIs(n int64) func([]Reading) bool {
	return func(vals []Reading) bool {
		for _, v := range vals {
			if v.Present && v.Value == n {
				return true
			}
		}
		return false
	}
}

func defaultRules() []Rule {
	return []Rule{
		{
			ID: "sysctl.ptrace-scope", Title: "Any process can read the memory of the user's other " +
				"processes",
			Sev: model.SeverityMedium,
			Desc: "kernel.yama.ptrace_scope is 0, so a process can attach a debugger to any other " +
				"process of the same user and read its memory. That memory can hold passwords and " +
				"session tokens. With 1, a process can only attach to the ones it started.",
			Keys:    []string{"kernel.yama.ptrace_scope"},
			Want:    "kernel.yama.ptrace_scope = 1",
			Set:     []string{"kernel.yama.ptrace_scope=1"},
			Flagged: is(0),
		},
		{
			ID: "sysctl.syncookies", Title: "Protection against SYN floods is off",
			Sev: model.SeverityMedium,
			Desc: "In a SYN flood, an attacker opens thousands of connections and never completes " +
				"them, until the server accepts no new ones. SYN cookies keep services reachable " +
				"during such an attack and change nothing the rest of the time.",
			Keys: []string{"net.ipv4.tcp_syncookies"},
			Want: "net.ipv4.tcp_syncookies = 1",
			Set:  []string{"net.ipv4.tcp_syncookies=1"},
			// 2 sends cookies for every connection, so only 0 is off.
			Flagged: is(0),
		},
		{
			ID: "sysctl.accept-redirects", Title: "ICMP redirects are accepted",
			Sev: model.SeverityMedium,
			Desc: "A machine on the same network can use ICMP redirects to send this host's " +
				"traffic through itself and read or change it. A server does not need them.",
			Keys:    []string{"net.ipv4.conf.all.accept_redirects"},
			Want:    "net.ipv4.conf.all.accept_redirects = 0",
			Set:     []string{"net.ipv4.conf.all.accept_redirects=0"},
			Flagged: isNot(0),
		},
		{
			ID: "sysctl.protected-links", Title: "Protections for symlinks and hard links are off",
			Sev: model.SeverityMedium,
			Desc: "A local user can place a link in a shared directory such as /tmp and trick a " +
				"program running as root into overwriting another file. These two settings block " +
				"that, and all common distributions turn them on.",
			Keys:    []string{"fs.protected_symlinks", "fs.protected_hardlinks"},
			Want:    "fs.protected_symlinks = 1` and `fs.protected_hardlinks = 1",
			Set:     []string{"fs.protected_symlinks=1", "fs.protected_hardlinks=1"},
			Flagged: anyIs(0),
		},
		{
			ID: "sysctl.kptr-restrict", Title: "Every user can see kernel memory addresses",
			Sev: model.SeverityLow,
			Desc: "Kernel addresses are random so that attacks on the kernel are harder. With " +
				"kernel.kptr_restrict at 0, any local user can read them from /proc, which undoes " +
				"that protection.",
			Keys:    []string{"kernel.kptr_restrict"},
			Want:    "kernel.kptr_restrict = 1",
			Set:     []string{"kernel.kptr_restrict=1"},
			Flagged: below(1),
		},
		{
			ID: "sysctl.dmesg-restrict", Title: "Every user can read the kernel log",
			Sev: model.SeverityLow,
			Desc: "The kernel log can contain memory addresses and hardware details that help a " +
				"local user attack the kernel. With kernel.dmesg_restrict at 0, every account can " +
				"read it.",
			Keys:    []string{"kernel.dmesg_restrict"},
			Want:    "kernel.dmesg_restrict = 1",
			Set:     []string{"kernel.dmesg_restrict=1"},
			Flagged: isNot(1),
		},
		{
			ID: "sysctl.sysrq", Title: "All Magic SysRq functions are on",
			Sev:         model.SeverityLow,
			Remediation: model.RemediationReview,
			Desc: "SysRq is a key combination the kernel handles itself. With kernel.sysrq at " +
				"1, anyone at the keyboard or the serial or IPMI console can kill processes, remount " +
				"disks or crash the machine without logging in. If you need some of these functions, " +
				"allow only those, for example with 176 (sync, remount read-only and reboot).",
			Keys: []string{"kernel.sysrq"},
			Want: "kernel.sysrq = 0",
			Set:  []string{"kernel.sysrq=0"},
			// Any other value is off or a restricted mask.
			Flagged: is(1),
		},
		{
			ID: "sysctl.rp-filter", Title: "Packets with a forged source address are not filtered",
			Sev:         model.SeverityLow,
			Remediation: model.RemediationReview,
			Desc: "Reverse-path filtering drops a packet when the host could not answer it " +
				"through the interface it came in on, which usually means its source address is " +
				"forged. Hosts with a VPN or several networks should use 2, which allows for more " +
				"than one route.",
			Keys:    []string{"net.ipv4.conf.all.rp_filter"},
			Want:    "net.ipv4.conf.all.rp_filter = 1",
			Set:     []string{"net.ipv4.conf.all.rp_filter=1"},
			Flagged: is(0),
		},
		{ID: "sysctl.accept-source-route", Title: "The host accepts source-routed IPv4 packets", Sev: model.SeverityMedium, Desc: "Source " +
			"routing lets the sender choose the path a packet takes, which can get it past a " +
			"firewall or router.", Keys: []string{"net.ipv4.conf.all.accept_source_route", "net.ipv4.conf.default.accept_source_route"}, Want: "net.ipv4.conf.all.accept_source_route " +
			"= 0` and `net.ipv4.conf.default.accept_source_route = 0", Set: []string{"net.ipv4.conf.all.accept_source_route=0", "net.ipv4.conf.default.accept_source_route=0"}, Flagged: anyIs(1)},
		{ID: "sysctl.send-redirects", Title: "The host sends ICMP redirects", Sev: model.SeverityMedium, Remediation: model.RemediationReview, Desc: "ICMP " +
			"redirects tell other machines to use a different route. Only a router needs to send " +
			"them, and an attacker on this host could use them to misdirect its neighbors.", Keys: []string{"net.ipv4.conf.all.send_redirects", "net.ipv4.conf.default.send_redirects"}, Want: "net.ipv4.conf.all.send_redirects " +
			"= 0` and `net.ipv4.conf.default.send_redirects = 0", Set: []string{"net.ipv4.conf.all.send_redirects=0", "net.ipv4.conf.default.send_redirects=0"}, Flagged: anyIs(1)},
		{ID: "sysctl.suid-dumpable", Title: "Programs with elevated privileges may write core dumps", Sev: model.SeverityMedium, Desc: "When " +
			"a program that runs with elevated privileges (setuid) crashes, its memory can be " +
			"written to a file. That memory can contain secrets.", Keys: []string{"fs.suid_dumpable"}, Want: "fs.suid_dumpable = 0", Set: []string{"fs.suid_dumpable=0"}, Flagged: isNot(0)},
		{ID: "sysctl.protected-fifos", Title: "Protection for named pipes in shared directories is " +
			"weak", Sev: model.SeverityMedium, Desc: "A " +
			"local user can create a named pipe (FIFO) in a directory such as /tmp and get a program " +
			"running as root to write to it. This setting blocks that.", Keys: []string{"fs.protected_fifos"}, Want: "fs.protected_fifos = 2", Set: []string{"fs.protected_fifos=2"}, Flagged: below(2)},
		{ID: "sysctl.protected-regular", Title: "Protection for files in shared directories is weak", Sev: model.SeverityMedium, Desc: "A " +
			"local user can create a file in a directory such as /tmp before a program running as " +
			"root does, and then control what the program works with. This setting blocks that.", Keys: []string{"fs.protected_regular"}, Want: "fs.protected_regular = 2", Set: []string{"fs.protected_regular=2"}, Flagged: below(2)},
		{ID: "sysctl.unprivileged-bpf", Title: "Any user can load BPF programs", Sev: model.SeverityMedium, Desc: "BPF " +
			"programs run inside the kernel. Bugs in that code have often let a local user become " +
			"root, and ordinary users do not need to load them.", Keys: []string{"kernel.unprivileged_bpf_disabled"}, Want: "kernel.unprivileged_bpf_disabled = 1", Set: []string{"kernel.unprivileged_bpf_disabled=1"}, Flagged: is(0)},
		{ID: "sysctl.perf-events", Title: "Any user can read performance data of the kernel", Sev: model.SeverityMedium, Desc: "Performance " +
			"events let a local user watch what the kernel is doing, which can reveal secrets and " +
			"memory addresses.", Keys: []string{"kernel.perf_event_paranoid"}, Want: "kernel.perf_event_paranoid = 2", Set: []string{"kernel.perf_event_paranoid=2"}, Flagged: below(2)},
		{ID: "sysctl.icmp-broadcasts", Title: "The host answers broadcast pings", Sev: model.SeverityLow, Desc: "An " +
			"attacker can send one ping to a whole network with a forged sender address, and every " +
			"machine that answers adds to the flood on the victim.", Keys: []string{"net.ipv4.icmp_echo_ignore_broadcasts"}, Want: "net.ipv4.icmp_echo_ignore_broadcasts = 1", Set: []string{"net.ipv4.icmp_echo_ignore_broadcasts=1"}, Flagged: isNot(1)},
		{ID: "sysctl.bogus-icmp-errors", Title: "Malformed ICMP errors are logged", Sev: model.SeverityLow, Desc: "Some " +
			"routers send malformed replies, and the kernel writes a warning for each one. They fill " +
			"the log and tell you nothing useful.", Keys: []string{"net.ipv4.icmp_ignore_bogus_error_responses"}, Want: "net.ipv4.icmp_ignore_bogus_error_responses = 1", Set: []string{"net.ipv4.icmp_ignore_bogus_error_responses=1"}, Flagged: isNot(1)},
		{ID: "sysctl.log-martians", Title: "Packets with impossible source addresses are not logged", Sev: model.SeverityLow, Desc: "Such " +
			"packets come from a routing mistake or a forged address. Logging them lets you notice.", Keys: []string{"net.ipv4.conf.all.log_martians", "net.ipv4.conf.default.log_martians"}, Want: "net.ipv4.conf.all.log_martians " +
			"= 1` and `net.ipv4.conf.default.log_martians = 1", Set: []string{"net.ipv4.conf.all.log_martians=1", "net.ipv4.conf.default.log_martians=1"}, Flagged: anyIs(0)},
		{ID: "sysctl.aslr", Title: "Memory addresses are not fully randomized", Sev: model.SeverityMedium, Desc: "Address " +
			"space randomization (ASLR) places a program's memory at random addresses, which makes " +
			"many attacks fail. It is off or only partly on.", Keys: []string{"kernel.randomize_va_space"}, Want: "kernel.randomize_va_space = 2", Set: []string{"kernel.randomize_va_space=2"}, Flagged: below(2)},
		{ID: "sysctl.core-uses-pid", Title: "Core dump file names do not include the process ID", Sev: model.SeverityLow, Desc: "Without " +
			"the process ID in the name, a new core dump can overwrite an earlier one.", Keys: []string{"kernel.core_uses_pid"}, Want: "kernel.core_uses_pid = 1", Set: []string{"kernel.core_uses_pid=1"}, Flagged: isNot(1)},
		{ID: "sysctl.ctrl-alt-del", Title: "Ctrl-Alt-Del reboots the host immediately", Sev: model.SeverityLow, Desc: "Anyone " +
			"at the keyboard or console can reboot this server with Ctrl-Alt-Del. It reboots without " +
			"shutting down cleanly, so data can be lost.", Keys: []string{"kernel.ctrl-alt-del"}, Want: "kernel.ctrl-alt-del = 0", Set: []string{"kernel.ctrl-alt-del=0"}, Flagged: isNot(0)},
		{ID: "sysctl.bpf-jit-harden", Title: "BPF code is not hardened for all users", Sev: model.SeverityMedium, Desc: "The " +
			"kernel compiles BPF programs to machine code, and attackers can use that step to place " +
			"their own code in the kernel. Hardening makes this harder.", Keys: []string{"net.core.bpf_jit_harden"}, Want: "net.core.bpf_jit_harden = 2", Set: []string{"net.core.bpf_jit_harden=2"}, Flagged: below(2)},
		{ID: "sysctl.tty-ldisc-autoload", Title: "Any user can make the kernel load terminal drivers", Sev: model.SeverityMedium, Desc: "Opening " +
			"a terminal can make the kernel load a line discipline, a driver that handles terminal " +
			"input. Old ones that nobody uses have had security bugs.", Keys: []string{"dev.tty.ldisc_autoload"}, Want: "dev.tty.ldisc_autoload = 0", Set: []string{"dev.tty.ldisc_autoload=0"}, Flagged: isNot(0)},
		{ID: "sysctl.ipv6-accept-redirects-all", Title: "The host accepts IPv6 ICMP redirects", Sev: model.SeverityMedium, Desc: "A " +
			"machine on the same network can use IPv6 redirects to send this host's traffic through " +
			"itself.", Keys: []string{"net.ipv6.conf.all.accept_redirects"}, Want: "net.ipv6.conf.all.accept_redirects = 0", Set: []string{"net.ipv6.conf.all.accept_redirects=0"}, Flagged: isNot(0)},
		{ID: "sysctl.ipv6-accept-redirects-default", Title: "New IPv6 interfaces will accept ICMP " +
			"redirects", Sev: model.SeverityMedium, Desc: "A " +
			"machine on the network of an interface added later could use redirects to send this " +
			"host's traffic through itself.", Keys: []string{"net.ipv6.conf.default.accept_redirects"}, Want: "net.ipv6.conf.default.accept_redirects = 0", Set: []string{"net.ipv6.conf.default.accept_redirects=0"}, Flagged: isNot(0)},
		{ID: "sysctl.ipv6-accept-source-route-all", Title: "The host accepts source-routed IPv6 " +
			"packets", Sev: model.SeverityMedium, Desc: "Source " +
			"routing lets the sender choose the path a packet takes, which can get it past a " +
			"firewall or router.", Keys: []string{"net.ipv6.conf.all.accept_source_route"}, Want: "net.ipv6.conf.all.accept_source_route = 0", Set: []string{"net.ipv6.conf.all.accept_source_route=0"}, Flagged: isNot(0)},
		{ID: "sysctl.ipv6-accept-source-route-default", Title: "New IPv6 interfaces will accept " +
			"source-routed packets", Sev: model.SeverityMedium, Desc: "On " +
			"an interface added later, the sender could choose the path a packet takes, which can " +
			"get it past a firewall or router.", Keys: []string{"net.ipv6.conf.default.accept_source_route"}, Want: "net.ipv6.conf.default.accept_source_route = 0", Set: []string{"net.ipv6.conf.default.accept_source_route=0"}, Flagged: isNot(0)},
		{ID: "sysctl.ipv6-send-redirects", Title: "The host sends IPv6 ICMP redirects", Sev: model.SeverityLow, Desc: "ICMP " +
			"redirects tell other machines to use a different route. Only a router needs to send " +
			"them.", Keys: []string{"net.ipv6.conf.all.send_redirects"}, Want: "net.ipv6.conf.all.send_redirects = 0", Set: []string{"net.ipv6.conf.all.send_redirects=0"}, Flagged: isNot(0)},
		{ID: "sysctl.ipv4-default-accept-redirects", Title: "New IPv4 interfaces will accept ICMP " +
			"redirects", Sev: model.SeverityMedium, Desc: "A " +
			"machine on the network of an interface added later could use redirects to send this " +
			"host's traffic through itself.", Keys: []string{"net.ipv4.conf.default.accept_redirects"}, Want: "net.ipv4.conf.default.accept_redirects = 0", Set: []string{"net.ipv4.conf.default.accept_redirects=0"}, Flagged: isNot(0)},
		{ID: "sysctl.ipv4-default-rp-filter", Title: "New IPv4 interfaces will not filter forged " +
			"source addresses", Sev: model.SeverityLow, Remediation: model.RemediationReview, Desc: "On " +
			"an interface added later, the host would accept packets even when it could not answer " +
			"them through that interface, which usually means the source address is forged.", Keys: []string{"net.ipv4.conf.default.rp_filter"}, Want: "net.ipv4.conf.default.rp_filter = 1", Set: []string{"net.ipv4.conf.default.rp_filter=1"}, Flagged: is(0)},
		{ID: "sysctl.proxy-arp-all", Title: "Proxy ARP is on for all interfaces", Sev: model.SeverityMedium, Remediation: model.RemediationReview, Desc: "With " +
			"proxy ARP, this host answers address lookups for other machines and passes their " +
			"traffic on. That can connect networks that should be separate.", Keys: []string{"net.ipv4.conf.all.proxy_arp"}, Want: "net.ipv4.conf.all.proxy_arp = 0", Set: []string{"net.ipv4.conf.all.proxy_arp=0"}, Flagged: isNot(0)},
		{ID: "sysctl.proxy-arp-default", Title: "Proxy ARP is on for new interfaces", Sev: model.SeverityMedium, Remediation: model.RemediationReview, Desc: "An " +
			"interface added later would answer address lookups for other machines and pass their " +
			"traffic on.", Keys: []string{"net.ipv4.conf.default.proxy_arp"}, Want: "net.ipv4.conf.default.proxy_arp = 0", Set: []string{"net.ipv4.conf.default.proxy_arp=0"}, Flagged: isNot(0)},
		{ID: "sysctl.multicast-forwarding", Title: "IPv4 multicast forwarding is on", Sev: model.SeverityLow, Remediation: model.RemediationReview, Desc: "This " +
			"host passes multicast traffic from one network to another. Only a multicast router " +
			"needs to do that.", Keys: []string{"net.ipv4.conf.all.mc_forwarding"}, Want: "net.ipv4.conf.all.mc_forwarding = 0", Set: []string{"net.ipv4.conf.all.mc_forwarding=0"}, Flagged: isNot(0)},
		{ID: "sysctl.bootp-relay", Title: "BOOTP relay is on", Sev: model.SeverityLow, Remediation: model.RemediationReview, Desc: "This " +
			"host accepts old BOOTP packets that are meant for other machines so that it can pass " +
			"them on. Only a BOOTP relay needs that.", Keys: []string{"net.ipv4.conf.all.bootp_relay"}, Want: "net.ipv4.conf.all.bootp_relay = 0", Set: []string{"net.ipv4.conf.all.bootp_relay=0"}, Flagged: isNot(0)},
		{ID: "sysctl.tcp-rfc1337", Title: "Protection for closing TCP connections is off", Sev: model.SeverityLow, Desc: "For " +
			"a short time after a TCP connection closes, a forged reset packet can disturb the next " +
			"connection between the same two machines. The protection from RFC 1337 ignores such " +
			"packets.", Keys: []string{"net.ipv4.tcp_rfc1337"}, Want: "net.ipv4.tcp_rfc1337 = 1", Set: []string{"net.ipv4.tcp_rfc1337=1"}, Flagged: isNot(1)},
	}
}

// Source identifies the sysctl domain.
func (*Checker) Source() model.Source { return model.SourceSysctl }

// Available requires a readable /proc/sys.
func (c *Checker) Available(_ context.Context, _ platform.Env) (bool, string) {
	fi, err := os.Stat(filepath.Join(c.Root, "kernel"))
	if err != nil || !fi.IsDir() {
		return false, "cannot read /proc/sys, so kernel parameters cannot be checked"
	}
	return true, ""
}

// Check reads each rule's parameters and flags weak values. A missing file is a
// parameter this kernel does not have. One that exists but cannot be read is
// reported in a PartialError.
func (c *Checker) Check(_ context.Context, env platform.Env) ([]model.Finding, error) {
	inContainer, containerWhy := c.containerGate()

	var findings []model.Finding
	var unreadable []string
	covered := 0
	byKey := origins(c.ConfDirs, c.ConfFile)
	for _, r := range c.Rules {
		vals := make([]Reading, len(r.Keys))
		failed := false
		for i, key := range r.Keys {
			v, err := c.readKey(key)
			switch {
			case err == nil:
				vals[i] = Reading{Value: v, Present: true}
			case os.IsNotExist(err):
				// this kernel does not have it
			default:
				unreadable = append(unreadable, key)
				failed = true
			}
		}
		if failed {
			continue
		}
		covered++
		if !r.Flagged(vals) {
			continue
		}
		dropIn := "/etc/sysctl.d/60-hostveil-" + strings.TrimPrefix(r.ID, "sysctl.") + ".conf"
		opts := []model.FindingOption{
			model.WithDescription(r.Desc),
			model.WithEvidence("value", evidenceFor(r.Keys, vals)),
			// Rollback measurements record this file's absence before fixing.
			model.WithEvidence("fix-target", dropIn),
			// A fix sees only the finding, never the Rule.
			model.WithEvidence("set", strings.Join(r.Set, ",")),
		}
		if origin, ok := originOf(r.Keys, vals, byKey); ok {
			opts = append(opts,
				model.WithEvidence("set-by", origin.String()),
				model.WithEvidence("fix-origin", origin.Path),
			)
			outranks := origin.Path == c.ConfFile ||
				filepath.Base(origin.Path) > filepath.Base(dropIn)
			if outranks {
				opts = append(opts, model.WithHowToFix(fmt.Sprintf(
					"`%s` sets this value and is read after everything in /etc/sysctl.d, so a new "+
						"file there would have no effect. Change that line to `%s`, then run `sysctl "+
						"--system` to apply it without a reboot.",
					origin, r.Want)))
			} else {
				opts = append(opts, model.WithHowToFix(fmt.Sprintf(
					"`%s` sets this value. To override it, add `%s` to a file under /etc/sysctl.d "+
						"(e.g. %s), then run `sysctl --system` to apply it without a reboot.",
					origin, r.Want, filepath.Base(dropIn))))
			}
		} else {
			opts = append(opts, model.WithHowToFix(fmt.Sprintf(
				"Add `%s` to a file under /etc/sysctl.d (e.g. 99-hardening.conf), then run `sysctl --system` to apply it without a reboot.", r.Want)))
		}
		kind := r.Remediation
		if kind == model.RemediationUnset {
			kind = model.RemediationAuto
		}
		f := model.NewFinding(r.ID, r.Title, r.Sev, model.SourceSysctl, kind, opts...)
		if inContainer {
			demoteForContainer(&f, containerWhy, "Add `"+r.Want+"` to a file under the host's /etc/sysctl.d, then run `sysctl --system` there.")
		}
		findings = append(findings, f)
	}
	if c.ModprobePath != "" && env.Runner != nil && platform.Has(env.Runner, "modprobe") {
		data := modprobeConfig(append([]string{filepath.Dir(c.ModprobePath)}, c.ModprobeDirs...))
		modules := []struct{ id, name string }{
			{"sysctl.module-dccp", "dccp"},
			{"sysctl.module-sctp", "sctp"},
			{"sysctl.module-rds", "rds"},
			{"sysctl.module-tipc", "tipc"},
			{"sysctl.module-usbstorage", "usb-storage"},
		}
		loaded, known := loadedModules(c.ProcModules)
		for _, module := range modules {
			if moduleBlocked(data, module.name) {
				continue
			}
			kind := model.RemediationReview
			opts := []model.FindingOption{
				model.WithDescription("The kernel can load this module when something asks for it. " +
					"Rarely used modules have had bugs that let a local user become root, and a USB " +
					"storage driver lets anyone with physical access copy data. Block the ones this " +
					"server does not need."),
				model.WithHowToFix("Check that you do not use " + module.name + ", then add `install " + module.name + " " +
					"/bin/false` to " + c.ModprobePath + "."),
				model.WithEvidence("config", c.ModprobePath), model.WithEvidence("module", module.name),
			}
			if known {
				state := "no"
				if loaded[strings.ReplaceAll(module.name, "-", "_")] {
					state = "yes"
				}
				opts = append(opts, model.WithEvidence("loaded", state))
				// Blocking a network protocol nothing has loaded cannot stop anything
				// that runs today, so it is Auto. usb-storage may be needed by a
				// backup drive that is not plugged in, so it stays Review.
				if state == "no" && module.name != "usb-storage" {
					kind = model.RemediationAuto
				}
			}
			f := model.NewFinding(module.id, "The kernel can load a module this server may not need: "+module.name, model.SeverityLow, model.SourceSysctl, kind, opts...)
			if inContainer {
				demoteForContainer(&f, containerWhy, "Add `install "+module.name+" /bin/false` to a file under the host's /etc/modprobe.d.")
			}
			findings = append(findings, f)
		}
	}
	if len(unreadable) > 0 {
		return findings, &check.PartialError{
			Reason: "cannot read " + strings.Join(unreadable, ", ") + "; those kernel parameters " +
				"were not checked",
			Covered: covered,
			Total:   len(c.Rules),
		}
	}
	return findings, nil
}

func moduleBlocked(data []byte, module string) bool {
	want := strings.ReplaceAll(module, "-", "_")
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(strings.SplitN(line, "#", 2)[0])
		if len(fields) < 3 || fields[0] != "install" || strings.ReplaceAll(fields[1], "-", "_") != want {
			continue
		}
		switch fields[2] {
		case "/bin/false", "/bin/true", "/usr/bin/false", "/usr/bin/true":
			return true
		}
	}
	return false
}

// modprobeConfig returns every .conf that modprobe reads from dirs as one text. A
// file hides one of the same name in a later directory (modprobe.d(5)), so an empty
// file in /etc can cancel the distribution's.
func modprobeConfig(dirs []string) []byte {
	var out []byte
	seen := map[string]bool{}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") || seen[e.Name()] {
				continue
			}
			seen[e.Name()] = true
			data, err := platform.ReadFileBounded(filepath.Join(dir, e.Name()), 1<<20)
			if err == nil {
				out = append(append(out, data...), '\n')
			}
		}
	}
	return out
}

// demoteForContainer makes a sysctl finding Manual when the scan runs inside a
// container. The reading is right, because /proc/sys shows the host kernel's value
// for every parameter that is not namespaced. A drop-in written here cannot reach
// that kernel, so the fix would report success and change nothing. Engine.classify
// takes the more cautious kind, so the registered fix is not offered.
func demoteForContainer(f *model.Finding, why, fixOnHost string) {
	f.Remediation = model.RemediationManual
	f.WhyNoFix = "This is a container. The setting belongs to the host's kernel, and no file in here " +
		"can change it."
	f.HowToFix = strings.ToUpper(why[:1]) + why[1:] + ". The setting belongs to the host's kernel, so a file written in here " +
		"cannot change it. " + fixOnHost
	f.Evidence["scanned_from"] = "inside a container"
}

// readKey reads one dotted sysctl key from Root as an integer. All audited
// parameters are single integers; anything else counts as unreadable.
func (c *Checker) readKey(key string) (int64, error) {
	path := filepath.Join(c.Root, strings.ReplaceAll(key, ".", "/"))
	data, err := os.ReadFile(path) //nolint:gosec // paths are the fixed rule table under /proc/sys
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, fmt.Errorf("%s: empty value", key)
	}
	n, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return n, nil
}

// evidenceFor renders the observed values in rule-key order, so that a repeat scan
// produces no spurious delta.
func evidenceFor(keys []string, vals []Reading) string {
	var parts []string
	for i, k := range keys {
		if vals[i].Present {
			parts = append(parts, fmt.Sprintf("%s=%d", k, vals[i].Value))
		}
	}
	return strings.Join(parts, model.EvidenceSeparator)
}

// loadedModules reads /proc/modules. known is false when it cannot be read.
func loadedModules(path string) (loaded map[string]bool, known bool) {
	if path == "" {
		return nil, false
	}
	data, err := platform.ReadFileBounded(path, 1<<20)
	if err != nil {
		return nil, false
	}
	loaded = map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		if name, _, ok := strings.Cut(line, " "); ok && name != "" {
			loaded[name] = true
		}
	}
	return loaded, true
}
