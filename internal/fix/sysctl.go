package fix

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/seolcu/hostveil/internal/model"
)

// dropInDir is where a persistent kernel parameter belongs on any systemd
// distribution. Hostveil writes one file per finding, which is what keeps the fixes independent: applying the
// second never has to read what the first wrote, and rolling one back
// cannot take another's line with it.
const dropInDir = "/etc/sysctl.d/"

// sysctlBenefit names what each kernel parameter buys, keyed by
// finding ID since buildSysctl/buildSysctlReview are two generic builders
// shared across every ID below. The same text is used for both the persist
// and (where offered) the immediate-apply alternative: TakesEffectOn and
// each action's own Warning already say how the two differ in timing and
// durability, so the benefit itself does not need to repeat that split.
var sysctlBenefit = map[string]string{
	"sysctl.ptrace-scope": "Restricts ptrace to a process's own children, closing a well-known " +
		"technique for one compromised process to read another's memory or inject code into it.",
	"sysctl.syncookies": "Enables SYN cookies, so a SYN-flood cannot exhaust the connection queue " +
		"and deny the host's legitimate services.",
	"sysctl.accept-redirects": "Stops the kernel trusting ICMP redirects, closing an easy way for " +
		"something on the local network to silently re-route this host's outbound traffic through itself.",
	"sysctl.protected-links": "Stops a process following a symlink it does not own in a world-writable " +
		"sticky directory, closing a classic local privilege-escalation and file-clobbering trick.",
	"sysctl.kptr-restrict": "Hides kernel pointer addresses from unprivileged reads of /proc, taking " +
		"away information an attacker would otherwise use to build a kernel exploit.",
	"sysctl.dmesg-restrict": "Stops unprivileged users reading the kernel log, which can leak " +
		"addresses and details useful for a kernel-level exploit.",
	"sysctl.sysrq": "Restricts the SysRq magic-key functions to the safe subset, closing the ones " +
		"that can dump memory or force a reboot from an unprivileged local session.",
	"sysctl.rp-filter": "Drops packets whose source address could not have arrived on the interface " +
		"they came in on, closing a common IP-spoofing technique.",
	"sysctl.accept-source-route": "Stops the kernel honoring source-routed packets, closing a way to " +
		"make traffic take a path chosen by whoever sent it.",
	"sysctl.send-redirects": "Stops this host sending ICMP redirects itself, which it should not be " +
		"doing unless it is a router; removes a route-injection tool a compromised host could " +
		"use against its neighbors.",
	"sysctl.suid-dumpable": "Stops a crashed setuid process writing a core dump that can contain " +
		"whatever secrets were in its memory at the moment it crashed.",
	"sysctl.protected-fifos": "Stops a process writing into a FIFO it does not own in a world-writable " +
		"sticky directory; the same class protected-links closes for symlinks.",
	"sysctl.protected-regular": "Stops a process writing into a regular file it does not own in a " +
		"world-writable sticky directory, for the same reason.",
	"sysctl.unprivileged-bpf": "Removes unprivileged users' ability to load BPF programs into the " +
		"kernel, closing a well-documented local privilege-escalation and kernel-exploit vector.",
	"sysctl.perf-events": "Restricts performance-counter access so an unprivileged user can't use it " +
		"to leak kernel addresses or run a side-channel attack against other processes.",
	"sysctl.icmp-broadcasts": "Stops this host answering ICMP echo requests sent to a broadcast " +
		"address, closing its use as an amplifier in a Smurf-style denial-of-service attack.",
	"sysctl.bogus-icmp-errors": "Stops the kernel logging bogus ICMP error responses as if real, " +
		"reducing log noise and a minor spoofing-detection blind spot.",
	"sysctl.log-martians": "Logs packets carrying an impossible source or destination address, giving " +
		"visibility into spoofing or misconfiguration attempts that would otherwise pass silently.",
	"sysctl.aslr": "Turns on full address space layout randomization, making a memory-corruption bug " +
		"substantially harder to turn into a reliable exploit.",
	"sysctl.core-uses-pid": "Includes the process ID in a core dump's filename, so a crash does not " +
		"silently overwrite an earlier one a security investigation might still need.",
	"sysctl.ctrl-alt-del": "Stops Ctrl-Alt-Del triggering an instant reboot, closing a trivial " +
		"denial-of-service available to anyone with physical or console access.",
	"sysctl.bpf-jit-harden": "Hardens the BPF JIT compiler's output against the spraying techniques " +
		"used to turn a BPF bug into kernel code execution.",
	"sysctl.tty-ldisc-autoload": "Stops the kernel auto-loading obscure TTY line disciplines on " +
		"request, closing a local privilege-escalation path specific line-discipline modules have " +
		"shipped in the past.",
	"sysctl.ipv6-accept-redirects-all": "Same protection as accept-redirects, for IPv6, applied to " +
		"every interface.",
	"sysctl.ipv6-accept-redirects-default": "Same protection as accept-redirects, for IPv6, as the " +
		"default template new interfaces inherit.",
	"sysctl.ipv6-accept-source-route-all": "Same protection as accept-source-route, for IPv6, every " +
		"interface.",
	"sysctl.ipv6-accept-source-route-default": "Same protection as accept-source-route, for IPv6, as " +
		"the default template.",
	"sysctl.ipv6-send-redirects": "Same protection as send-redirects, for IPv6.",
	"sysctl.ipv4-default-accept-redirects": "Same protection as accept-redirects, as the IPv4 default " +
		"template new interfaces inherit.",
	"sysctl.ipv4-default-rp-filter": "Same protection as rp-filter, as the default template.",
	"sysctl.proxy-arp-all": "Stops the kernel answering ARP on behalf of other hosts across " +
		"interfaces, closing an easy way to bridge or spoof between network segments this host sits on.",
	"sysctl.proxy-arp-default": "Same protection as proxy-arp-all, as the default template.",
	"sysctl.multicast-forwarding": "Stops this host relaying multicast traffic between interfaces it " +
		"has no business routing for.",
	"sysctl.bootp-relay": "Stops this host forwarding BOOTP/DHCP broadcasts between networks it has " +
		"no business relaying for.",
	"sysctl.tcp-rfc1337": "Protects against TIME-WAIT assassination, so an off-path attacker cannot " +
		"reset a connection sitting in TIME_WAIT by spoofing packets at it.",
}

// registerSysctl wires the kernel-hardening fixes into the registry.
//
// Unambiguous sysctl findings are Auto: one reversible drop-in records the
// desired value without changing the running kernel underneath an unattended
// operator. Topology-dependent findings are Review, with two
// independent alternatives:
//
//   - write a drop-in; persistent, and takes effect at the next boot or
//     the next `sysctl --system`;
//   - `sysctl -w`; takes effect immediately, and is lost at the next boot.
//
// Neither is strictly better for those topology-dependent controls, which is
// what makes this a choice. Offering only "do both, in
// order" would be the sequential shape Review exists to refuse.
//
// This is the arrangement fix.Default's register anticipated: the blocker
// was that an edit action could not create a file, so the drop-in
// alternative could not exist and the remaining one had no partner.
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

// moduleBlockBenefit is keyed by finding ID, since
// usbstorage's benefit (physical media) is a different story from the other
// four (rarely-used network protocols with a history of local kernel bugs).
var moduleBlockBenefit = map[string]string{
	"sysctl.module-dccp": "Removes the kernel's ability to load the DCCP module at all; a " +
		"rarely-used protocol on an ordinary self-hosted server, and one that has shown up " +
		"repeatedly as a local attack vector when left loadable.",
	"sysctl.module-sctp": "Removes the kernel's ability to load the SCTP module at all; the same " +
		"reasoning as DCCP: rarely used here, and a repeat source of local kernel bugs when loadable.",
	"sysctl.module-rds": "Removes the kernel's ability to load the RDS module at all; the same " +
		"reasoning as DCCP: rarely used here, and a repeat source of local kernel bugs when loadable.",
	"sysctl.module-tipc": "Removes the kernel's ability to load the TIPC module at all; the same " +
		"reasoning as DCCP: rarely used here, and a repeat source of local kernel bugs when loadable.",
	"sysctl.module-usbstorage": "Removes the kernel's ability to load the USB mass-storage driver, " +
		"closing a common way to pull data off or introduce malware onto a physically-accessible server " +
		"via a USB drive.",
}

// moduleBlockEffect is "" when the module is not loaded: modprobe reads the
// block on every load request, so from the moment the file is written the
// module cannot come in. A loaded module stays until the next reboot.
func moduleBlockEffect(f model.Finding) string {
	if f.Evidence["loaded"] == "no" {
		return ""
	}
	return "the next reboot"
}

func buildModuleBlock(f model.Finding) (Fix, error) {
	path, module := f.Evidence["config"], f.Evidence["module"]
	if path == "" || module == "" {
		return Fix{}, fmt.Errorf("finding %s has incomplete module evidence", f.ID)
	}
	return Fix{Label: "Block optional kernel module " + module, Kind: model.RemediationAuto, Actions: []Action{{
		Label:           "Persist a modprobe install block",
		Benefit:         moduleBlockBenefit[f.ID],
		Warning:         "Confirm this host does not use " + module + " before applying.",
		Kind:            ActionEdit,
		Path:            path,
		CreateIfMissing: true,
		TakesEffectOn:   moduleBlockEffect(f),
		Transform: func(in []byte) ([]byte, error) {
			line := "install " + module + " /bin/false"
			if strings.Contains(string(in), line) {
				return in, nil
			}
			out := append([]byte(nil), bytes.TrimRight(in, "\n")...)
			if len(out) > 0 {
				out = append(out, '\n')
			}
			return append(out, []byte(line+"\n")...), nil
		}}}}, nil
}

// buildSysctl persists the finding's exact key=value pairs and loads the file
// it wrote, so on an ordinary host the running kernel has the value when the
// fix reports success.
//
// It used to write the file only, on the grounds that unattended application
// should stay a file edit. The cost was that `fix --all` changed nothing a
// scan could see: the checker reads /proc/sys, every one of these findings
// stayed charged until a reboot, and the next scan listed them as open again.
// The values here are the unambiguous ones (the topology-dependent keys are
// buildSysctlReview), so loading them now is as safe as loading them at boot,
// and both halves are reversible:
//
//   - ApplyNow is `sysctl -p <file>`. Where the kernel refuses it (a
//     container's read-only /proc/sys), the file stays and the fix is pending
//     on TakesEffectOn, as it always was.
//   - RestoreNow writes back the runtime values the scan recorded, so a
//     rollback restores the kernel as well as the file. Where the kernel
//     refused ApplyNow it refuses this too, and the rollback is the file.
func buildSysctl(f model.Finding) (Fix, error) {
	pairs, err := sysctlPairs(f)
	if err != nil {
		return Fix{}, err
	}
	a := persistSysctl(f, pairs, sysctlBenefit[f.ID])
	a.ApplyNow = [][]string{{"sysctl", "-e", "-p", a.Path}}
	a.RestoreNow = sysctlRestore(f, pairs)

	return Fix{
		Label:   "Harden " + strings.Join(keysOf(pairs), ", "),
		Kind:    model.RemediationAuto,
		Actions: []Action{a},
	}, nil
}

// sysctlRestore returns `sysctl -w key=value` for each key the fix sets, with
// the value the scan read from /proc/sys before the fix (the finding's
// "value" evidence). A key with no recorded value is left alone, and
// with none at all there is nothing to run.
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

// buildSysctlReview retains an immediate, non-persistent alternative for
// settings whose correct persistent value depends on the host being a router,
// relay, or multi-homed. Those choices remain explicitly human-approved.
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
		Label: "Harden " + strings.Join(keysOf(pairs), ", "),
		Kind:  model.RemediationReview,
		Actions: []Action{
			persistSysctl(f, pairs, sysctlBenefit[f.ID]),
			{
				Label:   "Apply it now: " + strings.Join(keysOf(pairs), ", "),
				Benefit: sysctlBenefit[f.ID],
				Warning: "Changes the running kernel immediately and has no rollback checkpoint.",
				Kind:    ActionExec, Commands: commands,
			},
		},
	}, nil
}

// legacyConfFile is read after every drop-in, so nothing written under
// /etc/sysctl.d can override it. Ubuntu ships /etc/sysctl.d/99-sysctl.conf as
// a symlink to it, which is how a file the operator has been editing for
// years silently outranks anything Hostveil writes.
const legacyConfFile = "/etc/sysctl.conf"

// persistSysctl builds the alternative that survives a reboot.
//
// Which file that is depends on the host. A drop-in only takes effect if
// nothing read after it assigns the same key, and systemd-sysctl reads every
// sysctl.d directory as one list sorted by file name, so a value already set
// in /etc/sysctl.conf, or in a drop-in sorting after ours, wins. Writing the
// drop-in anyway is the worst available outcome: the file appears, the fix
// reports success, a checkpoint is recorded, and the value comes back at the
// next boot with nothing to explain it.
//
// So when the checker named an origin that outranks the drop-in, this edits
// that file instead. The finding's "set-by" evidence carries it as path:line;
// only the path is used, because a line number recorded during the scan is
// not a safe index into the bytes handed to a pure Transform later.
// sysctlEffect is what puts a persisted parameter in force.
//
// Both persist actions carry it, and until they did this fact lived in their
// Warning prose; "The running kernel keeps its current value until one of
// those happens", where a human could read it and nothing could act on it.
// The sysctl checker reads /proc/sys, so the file this fix writes is not the
// object the domain reports on: exactly the artifact-versus-oracle mismatch
// Action.TakesEffectOn exists to declare, present since before the field did.
//
// It is the first alternative of a Review, so `fix --all --review` takes this
// path, which is the path the measurement harness's reviewed phase takes, and
// that harness never reboots.
const sysctlEffect = "`sysctl --system`, or the next boot"

func persistSysctl(f model.Finding, pairs []string, benefit string) Action {
	dropIn := dropInDir + "60-hostveil-" + strings.TrimPrefix(f.ID, "sysctl.") + ".conf"
	origin := originPath(f)

	if origin != "" && readAfter(origin, dropIn) && operatorOwned(origin) {
		return Action{
			Label:         "Persist it: correct " + origin,
			Benefit:       benefit,
			Warning:       "Edits a file you wrote. " + origin + " is read after everything in /etc/sysctl.d, so a new file there would be overridden: this changes the line that decides the value.",
			TakesEffectOn: sysctlEffect,
			Kind:          ActionEdit,
			Path:          origin,
			// No VerifyCmd: `sysctl -p` would *apply* the file, and the transform below only ever rewrites the value
			// of an existing assignment or appends a well-formed line, so it
			// cannot produce syntax the loader would reject.
			Transform: func(in []byte) ([]byte, error) {
				return setSysctlAssignments(in, pairs, sysctlStamp(f)), nil
			},
		}
	}

	body := sysctlDropIn(f, pairs)
	warning := ""
	if origin != "" && readAfter(origin, dropIn) {
		// Reachable only if a distribution ships a late-sorting file setting
		// an unsafe value, which none do, so Hostveil does not edit
		// package-owned files under /usr/lib to work around it (an upgrade
		// would undo the change with no checkpoint involved). It says so
		// instead of reporting a success the next boot will contradict.
		warning = "This will not take effect: " + origin + " sets the same parameter and is read after /etc/sysctl.d. " +
			"Change it there, or remove that assignment, before relying on this file."
	}
	return Action{
		Label:           "Persist it: write " + dropIn,
		Benefit:         benefit,
		Warning:         warning,
		TakesEffectOn:   sysctlEffect,
		Kind:            ActionEdit,
		Path:            dropIn,
		CreateIfMissing: true,
		Transform: func(in []byte) ([]byte, error) {
			// Idempotent: a drop-in this fix already wrote is
			// returned unchanged. Applying a
			// fix twice is not an error the user should have to
			// avoid, and a file with the line twice is not wrong
			// so much as it is evidence of a tool that does not
			// know what it has done.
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
// when no file did, in which case the value is the kernel's own default and
// a drop-in is the right answer.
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

// readAfter reports whether origin is loaded after dropIn, which is what
// decides whether writing dropIn would change anything.
func readAfter(origin, dropIn string) bool {
	if origin == legacyConfFile {
		return true
	}
	return filepath.Base(origin) > filepath.Base(dropIn)
}

// operatorOwned reports whether a configuration file is the operator's to
// edit. Files under /usr/lib belong to a package and are replaced on upgrade;
// files under /run are regenerated at boot. Editing either would be undone by
// something that leaves no history entry and that rollback cannot reach.
func operatorOwned(path string) bool {
	return path == legacyConfFile || strings.HasPrefix(path, "/etc/")
}

// setSysctlAssignments rewrites each pair's value where the file already
// assigns that key, and appends the ones it does not.
//
// Every assignment of a key is rewritten: the last is the
// one that wins today, but leaving an earlier line contradicting it turns the
// file into something whose effect an operator has to derive. The left-hand side is preserved byte for byte, which keeps the
// slash-separated spelling and systemd's leading "-" marker intact.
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
	// Appended: this file is read last, so the end of it
	// is the one position guaranteed to win.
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

// cutAssignment splits a configuration line at its "=", returning the
// left-hand side with its original spacing and comment lines rejected.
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

// sameSysctlKey compares a line's left-hand side with a parameter name,
// ignoring spacing, the leading "-" marker, and dot-versus-slash separators.
// A glob never matches: it selects parameters beyond the one being fixed, so
// rewriting its value would change others silently.
func sameSysctlKey(lhs, key string) bool {
	got := strings.TrimPrefix(strings.TrimSpace(lhs), "-")
	if strings.ContainsAny(got, "*?") {
		return false
	}
	return strings.ReplaceAll(got, "/", ".") == strings.ReplaceAll(key, "/", ".")
}

// sysctlStamp is the comment written above an appended assignment. An
// unattributed line in a file the operator maintains is indistinguishable
// from something a compromise left behind.
func sysctlStamp(f model.Finding) string {
	return fmt.Sprintf("\n# Added by Hostveil for %s (%s). Run: hostveil rollback <id> to revert.\n", f.ID, f.Title)
}

// sysctlPairs reads the key=value list the checker recorded.
//
// A finding without it is an error. Hostveil builds no fix from a guess:
// the alternative would be deriving the values from the finding ID, which
// is exactly the kind of invented mapping the CVE fixes are declined for.
func sysctlPairs(f model.Finding) ([]string, error) {
	raw := f.Evidence["set"]
	if raw == "" {
		return nil, fmt.Errorf("finding %s carries no 'set' evidence, so there is no value to write", f.ID)
	}
	var out []string
	for _, kv := range strings.Split(raw, ",") {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		if k, _, ok := strings.Cut(kv, "="); !ok || k == "" {
			return nil, fmt.Errorf("finding %s has malformed 'set' evidence %q", f.ID, raw)
		}
		out = append(out, kv)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("finding %s has empty 'set' evidence", f.ID)
	}
	return out, nil
}

// sysctlDropIn renders the file body: a comment naming what wrote it and
// why, then one `key = value` line per parameter.
//
// The comment matters more than it looks. This file appears in /etc on a
// host the operator administers, and an unattributed one-line config is
// indistinguishable from something a compromise left behind.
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
