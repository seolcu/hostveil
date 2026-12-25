package fix

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/seolcu/hostveil/internal/model"
)

// dropInDir is where a persistent kernel parameter belongs on any systemd
// distribution. Hostveil writes one file per finding, so rolling one fix back
// cannot take another's line with it.
const dropInDir = "/etc/sysctl.d/"

// sysctlBenefit is the Benefit of each kernel parameter, shared by the persist
// and the immediate-apply alternatives.
var sysctlBenefit = map[string]string{
	"sysctl.ptrace-scope": "A process can only read the memory of processes it started, so a program " +
		"that an attacker takes over can no longer read the secrets of another.",
	"sysctl.syncookies": "Services stay reachable during a SYN flood.",
	"sysctl.accept-redirects": "Nobody on the local network can use ICMP redirects to send this " +
		"host's traffic through their own machine.",
	"sysctl.protected-links": "A local user can no longer use a link in /tmp to make a program " +
		"running as root overwrite another file.",
	"sysctl.kptr-restrict": "Only root can see kernel memory addresses, which makes attacks on the " +
		"kernel harder.",
	"sysctl.dmesg-restrict": "Only root can read the kernel log, which can contain details that help " +
		"an attack on the kernel.",
	"sysctl.sysrq": "Nobody at the keyboard or console can use SysRq to crash the machine, kill " +
		"processes or remount disks.",
	"sysctl.rp-filter": "The host drops packets whose source address is probably forged.",
	"sysctl.accept-source-route": "Nobody can choose the path of a packet to get past a firewall or " +
		"router.",
	"sysctl.send-redirects": "This host no longer tells its neighbors to change their routes. If " +
		"someone breaks in, they cannot use redirects to misdirect other machines.",
	"sysctl.suid-dumpable": "Secrets in the memory of a program with elevated privileges are not " +
		"written to disk when it crashes.",
	"sysctl.protected-fifos": "A program running as root can no longer be tricked into writing to " +
		"another user's named pipe in /tmp.",
	"sysctl.protected-regular": "A program running as root can no longer be tricked into using " +
		"another user's file in /tmp.",
	"sysctl.unprivileged-bpf": "Only root can load BPF programs, so ordinary users cannot use bugs " +
		"in that part of the kernel.",
	"sysctl.perf-events": "Ordinary users can no longer watch kernel activity through performance " +
		"events.",
	"sysctl.icmp-broadcasts":   "Nobody can use this host to amplify a ping flood against someone else.",
	"sysctl.bogus-icmp-errors": "Malformed ICMP errors no longer fill the kernel log.",
	"sysctl.log-martians": "The log shows packets with an impossible source address, so you can " +
		"notice a routing mistake or forged traffic.",
	"sysctl.aslr":           "Programs run at random memory addresses, which makes many attacks fail.",
	"sysctl.core-uses-pid":  "Each core dump gets its own file and does not overwrite an earlier one.",
	"sysctl.ctrl-alt-del":   "Ctrl-Alt-Del no longer reboots the host without a clean shutdown.",
	"sysctl.bpf-jit-harden": "It is harder to use BPF to place an attacker's code in the kernel.",
	"sysctl.tty-ldisc-autoload": "Ordinary users can no longer make the kernel load old terminal " +
		"drivers.",
	"sysctl.ipv6-accept-redirects-all": "Nobody on the local network can use IPv6 redirects to send " +
		"this host's traffic through their own machine.",
	"sysctl.ipv6-accept-redirects-default": "Interfaces added later ignore IPv6 redirects as well.",
	"sysctl.ipv6-accept-source-route-all": "Nobody can choose the path of an IPv6 packet to get past " +
		"a firewall or router.",
	"sysctl.ipv6-accept-source-route-default": "Interfaces added later refuse source-routed IPv6 " +
		"packets as well.",
	"sysctl.ipv6-send-redirects": "This host no longer tells its neighbors to change their IPv6 " +
		"routes.",
	"sysctl.ipv4-default-accept-redirects": "Interfaces added later ignore ICMP redirects as well.",
	"sysctl.ipv4-default-rp-filter": "Interfaces added later drop packets with a forged source " +
		"address as well.",
	"sysctl.proxy-arp-all": "This host stops answering address lookups for other machines, so it no " +
		"longer connects networks that should be separate.",
	"sysctl.proxy-arp-default": "Interfaces added later do not answer address lookups for other " +
		"machines.",
	"sysctl.multicast-forwarding": "This host stops passing multicast traffic between networks.",
	"sysctl.bootp-relay":          "This host stops accepting BOOTP packets meant for other machines.",
	"sysctl.tcp-rfc1337":          "A forged reset packet can no longer disturb a new TCP connection.",
}

// registerSysctl wires the kernel-hardening fixes into the registry. Findings
// whose right value depends on the host's topology are Review with two
// alternatives; the rest are Auto.
func registerSysctl(r *Registry) {
	review := map[string]bool{
		"sysctl.sysrq": true, "sysctl.rp-filter": true,
		"sysctl.send-redirects": true, "sysctl.ipv4-default-rp-filter": true,
		"sysctl.proxy-arp-all": true, "sysctl.proxy-arp-default": true,
		"sysctl.multicast-forwarding": true, "sysctl.bootp-relay": true,
	}
	for _, id := range []string{
		"sysctl.ptrace-scope",
		"sysctl.syncookies",
		"sysctl.accept-redirects",
		"sysctl.protected-links",
		"sysctl.kptr-restrict",
		"sysctl.dmesg-restrict",
		"sysctl.sysrq",
		"sysctl.rp-filter",
		"sysctl.accept-source-route",
		"sysctl.send-redirects",
		"sysctl.suid-dumpable",
		"sysctl.protected-fifos",
		"sysctl.protected-regular",
		"sysctl.unprivileged-bpf",
		"sysctl.perf-events",
		"sysctl.icmp-broadcasts",
		"sysctl.bogus-icmp-errors",
		"sysctl.log-martians",
		"sysctl.aslr",
		"sysctl.core-uses-pid",
		"sysctl.ctrl-alt-del",
		"sysctl.bpf-jit-harden",
		"sysctl.tty-ldisc-autoload",
		"sysctl.ipv6-accept-redirects-all",
		"sysctl.ipv6-accept-redirects-default",
		"sysctl.ipv6-accept-source-route-all",
		"sysctl.ipv6-accept-source-route-default",
		"sysctl.ipv6-send-redirects",
		"sysctl.ipv4-default-accept-redirects",
		"sysctl.ipv4-default-rp-filter",
		"sysctl.proxy-arp-all",
		"sysctl.proxy-arp-default",
		"sysctl.multicast-forwarding",
		"sysctl.bootp-relay",
		"sysctl.tcp-rfc1337",
	} {
		builder := buildSysctl
		if review[id] {
			builder = buildSysctlReview
		}
		r.Register(id, builder)
	}
	for _, id := range []string{"sysctl.module-dccp", "sysctl.module-sctp", "sysctl.module-rds", "sysctl.module-tipc", "sysctl.module-usbstorage"} {
		r.Register(id, buildModuleBlock)
	}
}

var moduleBlockBenefit = map[string]string{
	"sysctl.module-dccp": "The kernel can no longer load DCCP, a network protocol few servers use. " +
		"Bugs in it have let local users become root.",
	"sysctl.module-sctp": "The kernel can no longer load SCTP, a network protocol few servers use, " +
		"so bugs in it cannot be used against this host.",
	"sysctl.module-rds": "The kernel can no longer load RDS, a network protocol few servers use. " +
		"Bugs in it have let local users become root.",
	"sysctl.module-tipc": "The kernel can no longer load TIPC, a network protocol few servers use, " +
		"so bugs in it cannot be used against this host.",
	"sysctl.module-usbstorage": "USB drives no longer work on this server, so nobody can plug one in " +
		"to copy data or bring in malware.",
}

// moduleBlockEffect is "" when the module is not loaded: modprobe reads the
// block on every load request, so it is in force once written. A loaded module
// stays until the next reboot.
func moduleBlockEffect(f model.Finding) string {
	if f.Evidence["loaded"] == "no" {
		return ""
	}
	return "the next reboot"
}

// hasLine reports whether text has the line, ignoring space around it. A
// commented-out copy does not count, because nothing reads it.
func hasLine(text, line string) bool {
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) == line {
			return true
		}
	}
	return false
}

func buildModuleBlock(f model.Finding) (Fix, error) {
	path, module := f.Evidence["config"], f.Evidence["module"]
	if path == "" || module == "" {
		return Fix{}, fmt.Errorf("finding %s does not say which kernel module to block; scan again "+
			"before fixing", f.ID)
	}
	return Fix{Label: "Block the kernel module " + module, Kind: model.RemediationAuto, Actions: []Action{{
		Label:           "Tell modprobe not to load the module",
		Benefit:         moduleBlockBenefit[f.ID],
		Warning:         "Check that this host does not use " + module + " before you apply this.",
		Kind:            ActionEdit,
		Path:            path,
		CreateIfMissing: true,
		TakesEffectOn:   moduleBlockEffect(f),
		Transform: func(in []byte) ([]byte, error) {
			line := "install " + module + " /bin/false"
			if hasLine(string(in), line) {
				return in, nil
			}
			out := append([]byte(nil), bytes.TrimRight(in, "\n")...)
			if len(out) > 0 {
				out = append(out, '\n')
			}
			return append(out, []byte(line+"\n")...), nil
		}}}}, nil
}

// buildSysctl persists the finding's exact key=value pairs and loads the file it
// wrote. The checker reads /proc/sys, so without the load the finding would stay
// until a reboot.
//
// Where the kernel refuses `sysctl -p` (a container's read-only /proc/sys), the
// file stays and the fix is pending on TakesEffectOn. RestoreNow writes back the
// runtime values the scan recorded.
func buildSysctl(f model.Finding) (Fix, error) {
	pairs, err := sysctlPairs(f)
	if err != nil {
		return Fix{}, err
	}
	a := persistSysctl(f, pairs, sysctlBenefit[f.ID])
	a.ApplyNow = [][]string{{"sysctl", "-e", "-p", a.Path}}
	a.RestoreNow = sysctlRestore(f, pairs)

	return Fix{
		Label:   "Set safer values for " + strings.Join(keysOf(pairs), ", "),
		Kind:    model.RemediationAuto,
		Actions: []Action{a},
	}, nil
}

// sysctlRestore returns `sysctl -w key=value` for each key the fix sets, with
// the value the scan read from /proc/sys. A key with no recorded value is left
// alone.
func sysctlRestore(f model.Finding, pairs []string) [][]string {
	before := map[string]string{}
	for _, kv := range strings.Split(f.Evidence["value"], ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if ok && k != "" {
			before[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	var cmds [][]string
	for _, kv := range pairs {
		k, _, _ := strings.Cut(kv, "=")
		if v, ok := before[k]; ok {
			cmds = append(cmds, []string{"sysctl", "-w", k + "=" + v})
		}
	}
	return cmds
}

// buildSysctlReview is for settings whose correct value depends on the host
// being a router, a relay or multi-homed. It adds an immediate, non-persistent
// alternative.
func buildSysctlReview(f model.Finding) (Fix, error) {
	pairs, err := sysctlPairs(f)
	if err != nil {
		return Fix{}, err
	}
	commands := make([][]string, 0, len(pairs))
	for _, kv := range pairs {
		commands = append(commands, []string{"sysctl", "-w", kv})
	}
	return Fix{
		Label: "Set safer values for " + strings.Join(keysOf(pairs), ", "),
		Kind:  model.RemediationReview,
		Actions: []Action{
			persistSysctl(f, pairs, sysctlBenefit[f.ID]),
			{
				Label:   "Set it now, until the next reboot: " + strings.Join(keysOf(pairs), ", "),
				Benefit: sysctlBenefit[f.ID],
				Warning: "This changes the running kernel immediately and is lost at the next " +
					"reboot. " + noRollback,
				Kind: ActionExec, Commands: commands,
			},
		},
	}, nil
}

// legacyConfFile is read after every drop-in, so nothing written under
// /etc/sysctl.d can override it. Ubuntu ships /etc/sysctl.d/99-sysctl.conf as a
// symlink to it.
const legacyConfFile = "/etc/sysctl.conf"

// sysctlEffect is what puts a persisted parameter in force.
const sysctlEffect = "`sysctl --system`, or the next boot"

// persistSysctl builds the alternative that survives a reboot. It edits the
// file the checker's "set-by" evidence names when that file outranks our
// drop-in, because the drop-in would then have no effect. Only the path is used:
// the line number may be stale by the time Transform runs.
func persistSysctl(f model.Finding, pairs []string, benefit string) Action {
	dropIn := dropInDir + "60-hostveil-" + strings.TrimPrefix(f.ID, "sysctl.") + ".conf"
	origin := originPath(f)

	if origin != "" && readAfter(origin, dropIn) && operatorOwned(origin) {
		return Action{
			Label:   "Set it permanently in " + origin,
			Benefit: benefit,
			Warning: "This changes the line in " + origin + " that sets the value. That file " +
				"is read after everything in /etc/sysctl.d, so a new file there would have no effect.",
			TakesEffectOn: sysctlEffect,
			Kind:          ActionEdit,
			Path:          origin,
			// No VerifyCmd: `sysctl -p` would apply the file, and the transform
			// only rewrites a value or appends a well-formed line.
			Transform: func(in []byte) ([]byte, error) {
				return setSysctlAssignments(in, pairs, sysctlStamp(f)), nil
			},
		}
	}

	body := sysctlDropIn(f, pairs)
	warning := ""
	if origin != "" && readAfter(origin, dropIn) {
		// A package-owned file under /usr/lib sorts later. Hostveil does not edit
		// those (an upgrade would undo it), so the Warning says the drop-in loses.
		warning = "This will have no effect: " + origin + " sets the same parameter and is read " +
			"after /etc/sysctl.d. Change the value there, or remove that line."
	}
	return Action{
		Label:           "Set it permanently in " + dropIn,
		Benefit:         benefit,
		Warning:         warning,
		TakesEffectOn:   sysctlEffect,
		Kind:            ActionEdit,
		Path:            dropIn,
		CreateIfMissing: true,
		Transform: func(in []byte) ([]byte, error) {
			// Applying the fix twice must not add the line twice.
			if bytes.Contains(in, []byte(body)) {
				return in, nil
			}
			if len(in) > 0 && !bytes.HasSuffix(in, []byte("\n")) {
				in = append(in, '\n')
			}
			return append(in, []byte(body)...), nil
		},
	}
}

// originPath is the file the checker found setting the observed value, or ""
// when the value is the kernel's own default.
func originPath(f model.Finding) string {
	raw := f.Evidence["set-by"]
	if raw == "" {
		return ""
	}
	// path:line. Cut from the right: a path may contain a colon.
	if i := strings.LastIndex(raw, ":"); i > 0 {
		return raw[:i]
	}
	return raw
}

// readAfter reports whether origin is loaded after dropIn and so overrides it.
// systemd-sysctl reads every sysctl.d directory as one list sorted by file name.
func readAfter(origin, dropIn string) bool {
	if origin == legacyConfFile {
		return true
	}
	return filepath.Base(origin) > filepath.Base(dropIn)
}

// operatorOwned reports whether a configuration file is the operator's to edit.
// A package upgrade replaces files under /usr/lib and a boot regenerates files
// under /run, so an edit there would be undone without a history entry.
func operatorOwned(path string) bool {
	return path == legacyConfFile || strings.HasPrefix(path, "/etc/")
}

// setSysctlAssignments rewrites each pair's value where the file already assigns
// that key, and appends the ones it does not. Every assignment of a key is
// rewritten, so no line contradicts the one that wins. The left-hand side is
// kept byte for byte, which preserves the slash-separated spelling and systemd's
// leading "-" marker.
func setSysctlAssignments(in []byte, pairs []string, stamp string) []byte {
	lines := strings.Split(string(in), "\n")
	seen := map[string]bool{}
	for _, kv := range pairs {
		key, value, _ := strings.Cut(kv, "=")
		for i, line := range lines {
			lhs, _, ok := cutAssignment(line)
			if !ok || !sameSysctlKey(lhs, key) {
				continue
			}
			lines[i] = lhs + "= " + value
			seen[key] = true
		}
	}

	out := strings.Join(lines, "\n")
	var missing []string
	for _, kv := range pairs {
		if key, _, _ := strings.Cut(kv, "="); !seen[key] {
			missing = append(missing, kv)
		}
	}
	if len(missing) == 0 {
		return []byte(out)
	}
	// Appended because the last assignment wins.
	if out != "" && !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	if !strings.Contains(out, stamp) {
		out += stamp
	}
	for _, kv := range missing {
		key, value, _ := strings.Cut(kv, "=")
		out += key + " = " + value + "\n"
	}
	return []byte(out)
}

// cutAssignment splits a configuration line at its "=", keeping the left-hand
// side's spacing and rejecting comments.
func cutAssignment(line string) (lhs, rhs string, ok bool) {
	if t := strings.TrimSpace(line); t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
		return "", "", false
	}
	l, r, found := strings.Cut(line, "=")
	if !found {
		return "", "", false
	}
	return l, r, true
}

// sameSysctlKey compares a line's left-hand side with a parameter name, ignoring
// spacing, the leading "-" marker, and dot-versus-slash separators. A glob never
// matches, because rewriting its value would change other parameters.
func sameSysctlKey(lhs, key string) bool {
	got := strings.TrimPrefix(strings.TrimSpace(lhs), "-")
	if strings.ContainsAny(got, "*?") {
		return false
	}
	return strings.ReplaceAll(got, "/", ".") == strings.ReplaceAll(key, "/", ".")
}

// sysctlStamp is the comment written above an appended assignment, so the
// operator can tell who added it.
func sysctlStamp(f model.Finding) string {
	return fmt.Sprintf("\n# Added by Hostveil for %s (%s). Run: hostveil rollback <id> to revert.\n", f.ID, f.Title)
}

// sysctlPairs reads the key=value list the checker recorded. A finding without
// it is an error, because deriving values from the finding ID would be a guess.
func sysctlPairs(f model.Finding) ([]string, error) {
	raw := f.Evidence["set"]
	if raw == "" {
		return nil, fmt.Errorf("finding %s does not say which value to set; scan again before fixing", f.ID)
	}
	var out []string
	for _, kv := range strings.Split(raw, ",") {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		if k, _, ok := strings.Cut(kv, "="); !ok || k == "" {
			return nil, fmt.Errorf("finding %s has a value to set that Hostveil cannot read: %q", f.ID, raw)
		}
		out = append(out, kv)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("finding %s does not say which value to set; scan again before fixing", f.ID)
	}
	return out, nil
}

// sysctlDropIn renders the file body: a comment naming what wrote it and why,
// then one `key = value` line per parameter.
func sysctlDropIn(f model.Finding, pairs []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Written by Hostveil for %s (%s).\n", f.ID, f.Title)
	b.WriteString("# Remove this file to revert, or run: hostveil rollback <id>\n")
	for _, kv := range pairs {
		k, v, _ := strings.Cut(kv, "=")
		fmt.Fprintf(&b, "%s = %s\n", k, v)
	}
	return b.String()
}

func keysOf(pairs []string) []string {
	out := make([]string, 0, len(pairs))
	for _, kv := range pairs {
		k, _, _ := strings.Cut(kv, "=")
		out = append(out, k)
	}
	return out
}
