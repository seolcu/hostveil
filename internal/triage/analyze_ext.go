package triage

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// --- userland rootkit cross-view & LD_PRELOAD env --------------------------

// userlandRootkit checks two userland hiding/injection signals:
//  1. proc-pids (age >= 2s from direct /proc enumeration) missing from ps output
//     (typical of LD_PRELOAD readdir hooks such as libprocesshider).
//  2. LD_PRELOAD= set inside any running process's /proc/<pid>/environ.
func (an *analysis) userlandRootkit() {
	if pa, pText, okP := an.b.one("proc-pids"); okP {
		if _, psText, okPS := an.b.one("ps"); okPS {
			psPIDs := map[string]bool{}
			for _, l := range lines(psText) {
				f := strings.Fields(l)
				if len(f) > 0 {
					psPIDs[f[0]] = true
				}
			}
			if len(psPIDs) > 0 {
				var ev []Evidence
				var hidden []string
				for i, l := range lines(pText) {
					f := strings.Split(l, "\t")
					if len(f) < 3 {
						continue
					}
					pid, exe := f[0], f[2]
					if !psPIDs[pid] {
						hidden = append(hidden, pid+"("+exe+")")
						ev = append(ev, Evidence{Artifact: pa.Path, Line: i + 1, Text: l})
					}
				}
				if len(hidden) > 0 {
					if len(ev) > 10 {
						ev = ev[:10]
					}
					an.add(Indicator{
						ID:       "process.hidden-pid",
						Verdict:  Compromise,
						Title:    "A running process in /proc is hidden from ps",
						Detail:   fmt.Sprintf("Cross-view check found long-lived process(es) %s in /proc that do not appear in ps output. Userland rootkits using LD_PRELOAD readdir hooks hide processes from ps.", strings.Join(hidden, ", ")),
						Evidence: ev,
					})
				}
			}
		}
	}

	if la, lText, ok := an.b.one("proc-ld-preload"); ok {
		var ev []Evidence
		var libs []string
		verdict := Suspicious
		for i, l := range lines(lText) {
			f := strings.SplitN(l, "\t", 2)
			if len(f) < 2 || strings.TrimSpace(f[1]) == "" {
				continue
			}
			libs = append(libs, fmt.Sprintf("pid %s -> %s", f[0], f[1]))
			e := Evidence{Artifact: la.Path, Line: i + 1, Text: l}
			if hiddenLibrary(f[1]) {
				verdict = Compromise
				ev = append([]Evidence{e}, ev...)
			} else {
				ev = append(ev, e)
			}
		}
		if len(ev) > 0 {
			if len(ev) > 10 {
				ev = ev[:10]
			}
			detail := "Container images set LD_PRELOAD to load an allocator such as jemalloc, so a library under a system directory may be ordinary. Confirm that each one belongs to its program."
			if verdict == Compromise {
				detail = "At least one library is in a temporary, home or hidden directory, where installed software keeps none. Attackers preload a library to hook system calls, steal credentials, or hide processes."
			}
			an.add(Indicator{
				ID:       "process.ld-preload-env",
				Verdict:  verdict,
				Title:    "A running process has LD_PRELOAD set in its environment",
				Detail:   fmt.Sprintf("Found LD_PRELOAD in /proc/<pid>/environ for %s. %s", strings.Join(libs, "; "), detail),
				Evidence: ev,
			})
		}
	}
}

// hiddenLibrary reports whether an LD_PRELOAD value names a library where
// installed software keeps none. The value may list several, separated by
// colons or spaces.
func hiddenLibrary(v string) bool {
	for _, p := range strings.FieldsFunc(v, func(r rune) bool { return r == ':' || r == ' ' }) {
		if scratchPath(p) || strings.HasPrefix(p, "/home/") || strings.HasPrefix(p, "/root/") || strings.Contains(p, "/.") {
			return true
		}
	}
	return false
}

// --- network (reverse shells) ----------------------------------------------

var (
	ssUsersRe = regexp.MustCompile(`users:\(\("([^"]+)",pid=(\d+)`)
	// Interactive shells and raw socket relays that should not hold an
	// established TCP session to a remote host on a server.
	reverseShellProgs = map[string]bool{
		"sh": true, "bash": true, "dash": true, "zsh": true, "ash": true,
		"nc": true, "ncat": true, "netcat": true, "socat": true,
	}
)

// network inspects ss -tunapH output for active reverse shells: a shell or
// raw network relay holding an established TCP connection to a non-loopback
// remote address.
func (an *analysis) network() {
	a, text, ok := an.b.one("ss")
	if !ok {
		return
	}
	for i, l := range lines(text) {
		f := strings.Fields(l)
		if len(f) < 6 {
			continue
		}
		proto, state, peer := f[0], f[1], f[5]
		if !strings.HasPrefix(proto, "tcp") || state != "ESTAB" {
			continue
		}
		peerHost, _, err := net.SplitHostPort(peer)
		if err != nil {
			continue
		}
		ip := net.ParseIP(strings.Trim(peerHost, "[]"))
		if ip == nil || ip.IsLoopback() {
			continue
		}
		m := ssUsersRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		prog, pid := m[1], m[2]
		if !reverseShellProgs[prog] {
			continue
		}
		an.add(Indicator{
			ID:      "network.reverse-shell",
			Verdict: Compromise,
			Title:   "A shell or network relay has an active remote TCP connection",
			Detail:  fmt.Sprintf("Process %s (PID %s) holds an established TCP connection to %s. Shells do not open remote TCP sockets on a healthy server; reverse shells do.", prog, pid, peer),
			Evidence: []Evidence{{
				Artifact: a.Path,
				Line:     i + 1,
				Text:     l,
			}},
		})
	}
}

// --- kernel taint ----------------------------------------------------------

// kernel inspects /proc/sys/kernel/tainted, cross-views /sys/module against
// lsmod for hidden loadable kernel modules, and inspects eBPF programs from
// bpftool for syscall/kernel hooking probes.
func (an *analysis) kernel() {
	an.kernelTaint()
	an.kernelModuleHidden()
	an.kernelEBPF()
}

func (an *analysis) kernelTaint() {
	a, text, ok := an.b.one("kernel-taint")
	if !ok {
		return
	}
	val, err := strconv.ParseUint(strings.TrimSpace(text), 10, 64)
	if err != nil || val == 0 {
		return
	}
	const (
		taintOutOfTree = 1 << 12
		taintUnsigned  = 1 << 13
	)
	var reasons []string
	if val&taintOutOfTree != 0 {
		reasons = append(reasons, "out-of-tree module loaded (O)")
	}
	if val&taintUnsigned != 0 {
		reasons = append(reasons, "unsigned module loaded (E)")
	}
	if len(reasons) == 0 {
		return
	}
	ev := []Evidence{{Artifact: a.Path, Line: 1, Text: strings.TrimSpace(text)}}
	if lm, lmText, ok := an.b.one("lsmod"); ok {
		for i, l := range lines(lmText) {
			if i == 0 || strings.TrimSpace(l) == "" {
				continue
			}
			if len(ev) < 5 {
				ev = append(ev, Evidence{Artifact: lm.Path, Line: i + 1, Text: l})
			}
		}
	}
	an.add(Indicator{
		ID:       "kernel.tainted",
		Verdict:  Suspicious,
		Title:    "The kernel is tainted by an out-of-tree or unsigned module",
		Detail:   fmt.Sprintf("/proc/sys/kernel/tainted is %d (%s). DKMS drivers (ZFS, WireGuard, VirtualBox, NVIDIA) set these bits legitimately; kernel rootkits also do. Confirm the modules in lsmod match drivers you installed.", val, strings.Join(reasons, ", ")),
		Evidence: ev,
	})
}

func (an *analysis) kernelModuleHidden() {
	sysArt, sysText, okSys := an.b.one("sys-modules")
	_, lmText, okLM := an.b.one("lsmod")
	if !okSys || !okLM {
		return
	}
	visible := map[string]bool{}
	for i, l := range lines(lmText) {
		if i == 0 {
			continue
		}
		f := strings.Fields(l)
		if len(f) > 0 {
			visible[strings.ReplaceAll(f[0], "-", "_")] = true
		}
	}
	if len(visible) == 0 {
		return
	}
	var ev []Evidence
	var hidden []string
	for i, l := range lines(sysText) {
		f := strings.Split(l, "\t")
		if len(f) < 2 || f[1] != "live" {
			continue
		}
		name := strings.ReplaceAll(f[0], "-", "_")
		if !visible[name] {
			hidden = append(hidden, f[0])
			ev = append(ev, Evidence{Artifact: sysArt.Path, Line: i + 1, Text: l})
		}
	}
	if len(hidden) == 0 {
		return
	}
	an.add(Indicator{
		ID:       "kernel.module-hidden",
		Verdict:  Compromise,
		Title:    "A live kernel module in /sys/module is missing from lsmod",
		Detail:   fmt.Sprintf("Cross-view check found live module(s) %s under /sys/module/*/initstate that do not appear in lsmod (/proc/modules). Loadable kernel module rootkits hide themselves from /proc/modules.", strings.Join(hidden, ", ")),
		Evidence: ev,
	})
}

var hookBPFType = map[string]bool{
	"kprobe": true, "kretprobe": true, "tracepoint": true,
	"raw_tracepoint": true, "tracing": true, "lsm": true,
}

func (an *analysis) kernelEBPF() {
	a, text, ok := an.b.one("bpftool-prog")
	if !ok || strings.TrimSpace(text) == "" {
		return
	}
	var progs []struct {
		ID   int    `json:"id"`
		Type string `json:"type"`
		Name string `json:"name"`
		Tag  string `json:"tag"`
		UID  int    `json:"uid"`
	}
	if err := json.Unmarshal([]byte(text), &progs); err != nil {
		return
	}
	var ev []Evidence
	for _, p := range progs {
		if !hookBPFType[p.Type] {
			continue
		}
		name := p.Name
		if name == "" {
			name = "(unnamed)"
		}
		ev = append(ev, Evidence{
			Artifact: a.Path,
			Text:     fmt.Sprintf("id=%d type=%s name=%s tag=%s uid=%d", p.ID, p.Type, name, p.Tag, p.UID),
		})
	}
	if len(ev) == 0 {
		return
	}
	if len(ev) > 10 {
		ev = ev[:10]
	}
	an.add(Indicator{
		ID:       "kernel.ebpf-suspicious",
		Verdict:  Suspicious,
		Title:    "Kernel-hooking eBPF programs are loaded",
		Detail:   fmt.Sprintf("bpftool reported %d eBPF program(s) of tracing/kprobe/lsm type. Observability agents (Falco, Cilium, bpftrace) use these hooks; eBPF rootkits also attach to syscalls and tracepoints. Verify each loaded program belongs to an installed agent.", len(ev)),
		Evidence: ev,
	})
}

// --- extended persistence --------------------------------------------------

var (
	sshForcedCmdRe    = regexp.MustCompile(`(?i)\bcommand="([^"]+)"`)
	ldPreloadAssignRe = regexp.MustCompile(`(?i)\bLD_PRELOAD\s*=`)
	sshdAuthKeysCmdRe = regexp.MustCompile(`(?i)^\s*AuthorizedKeysCommand\s+(.+)$`)
	// A server-side script in a web root, and a script or hidden file in a
	// temporary directory. Programs write sessions, caches and sockets to
	// /tmp all the time, so other files there say nothing.
	containerLayerExec    = regexp.MustCompile(`(?i)/(?:var/www|srv|app|public|html|uploads?|files|media|storage|attachments?)/.*\.(?:php\d?|phtml|phar|jsp|aspx?|cgi)$`)
	containerLayerScratch = regexp.MustCompile(`(?i)^/(?:tmp|var/tmp|dev/shm)/(?:.*/)?(?:\.[^/]+|[^/]+\.(?:sh|py|pl|rb|php\d?|elf|so))$`)
)

func (an *analysis) persistenceExtended() {
	// User-level systemd units (~/.config/systemd/user/*)
	for _, a := range an.b.all("user-unit") {
		for i, l := range lines(an.b.text(a)) {
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "#") || !strings.HasPrefix(t, "Exec") {
				continue
			}
			if m := dangerousCommand.FindString(t); m != "" {
				an.add(Indicator{
					ID:      "persistence.user-unit",
					Verdict: Compromise,
					Title:   "A user systemd unit runs a downloaded or hidden program",
					Detail:  a.Source + " runs `" + strings.TrimSpace(m) + "`. User systemd units survive logouts when lingering is enabled and let a non-root account keep persistence.",
					Evidence: []Evidence{{
						Artifact: a.Path,
						Line:     i + 1,
						Text:     l,
					}},
				})
			}
		}
	}

	// Shell profiles (/etc/profile.d/*, ~/.bashrc, ~/.profile, ~/.bash_profile)
	for _, a := range an.b.all("profile") {
		for i, l := range lines(an.b.text(a)) {
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if m := dangerousCommand.FindString(t); m != "" {
				an.add(Indicator{
					ID:      "persistence.shell-profile",
					Verdict: Compromise,
					Title:   "A shell startup file runs a downloaded or hidden command",
					Detail:  a.Source + " contains `" + strings.TrimSpace(m) + "`. Commands placed in shell startup files run every time the account opens a shell.",
					Evidence: []Evidence{{
						Artifact: a.Path,
						Line:     i + 1,
						Text:     l,
					}},
				})
				continue
			}
			if ldPreloadAssignRe.MatchString(t) {
				an.add(Indicator{
					ID:      "persistence.shell-profile",
					Verdict: Compromise,
					Title:   "A shell startup file sets LD_PRELOAD",
					Detail:  a.Source + " exports LD_PRELOAD, forcing every command started from that shell to load an extra shared library.",
					Evidence: []Evidence{{
						Artifact: a.Path,
						Line:     i + 1,
						Text:     l,
					}},
				})
			}
		}
	}

	// SSH authorized_keys forced-command backdoors
	for _, a := range an.b.all("authorized_keys") {
		for i, l := range lines(an.b.text(a)) {
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			m := sshForcedCmdRe.FindStringSubmatch(t)
			if m == nil {
				continue
			}
			if bad := dangerousCommand.FindString(m[1]); bad != "" {
				an.add(Indicator{
					ID:      "persistence.ssh-forced-command",
					Verdict: Compromise,
					Title:   "An SSH authorized_keys entry runs a suspicious forced command",
					Detail:  fmt.Sprintf("%s forces `command=%q` on login, which contains `%s`. Forced commands are used to restrict backup keys, and attackers also use them to trigger hidden payloads.", a.Source, m[1], strings.TrimSpace(bad)),
					Evidence: []Evidence{{
						Artifact: a.Path,
						Line:     i + 1,
						Text:     l,
					}},
				})
			}
		}
	}

	// SSHD drop-ins setting AuthorizedKeysCommand to a scratch path or dangerous command
	for _, a := range an.b.all("sshd-dropin") {
		for i, l := range lines(an.b.text(a)) {
			m := sshdAuthKeysCmdRe.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			cmd := strings.TrimSpace(m[1])
			if scratchPath(cmd) || dangerousCommand.MatchString(cmd) {
				an.add(Indicator{
					ID:      "persistence.sshd-command",
					Verdict: Compromise,
					Title:   "An SSH daemon config runs an unusual AuthorizedKeysCommand",
					Detail:  fmt.Sprintf("%s sets AuthorizedKeysCommand to %q. sshd executes this helper on every SSH authentication attempt; pointing it at a temporary path is a stealthy persistence technique.", a.Source, cmd),
					Evidence: []Evidence{{
						Artifact: a.Path,
						Line:     i + 1,
						Text:     l,
					}},
				})
			}
		}
	}
}

// --- containers ------------------------------------------------------------

func (an *analysis) containers() {
	// 1. Check container writable-layer diffs for dropped scripts or scratch binaries.
	if a, text, ok := an.b.one("container-diff"); ok {
		scripts, scratch := map[string][]Evidence{}, map[string][]Evidence{}
		for i, l := range lines(text) {
			f := strings.Split(l, "\t")
			if len(f) < 3 || (f[1] != "A" && f[1] != "C") {
				continue
			}
			e := Evidence{Artifact: a.Path, Line: i + 1, Text: l}
			if containerLayerExec.MatchString(f[2]) {
				scripts[f[0]] = append(scripts[f[0]], e)
			} else if containerLayerScratch.MatchString(f[2]) {
				scratch[f[0]] = append(scratch[f[0]], e)
			}
		}
		for _, cname := range sortedKeys(scripts) {
			ev := scripts[cname]
			an.add(Indicator{
				ID:       "container.script-in-layer",
				Verdict:  Compromise,
				Title:    "A server-side script was written into a running container's layer",
				Detail:   fmt.Sprintf("Container %s has %d added or modified server-side script(s) in its writable layer. An image ships its scripts and keeps data in volumes; a PHP or JSP file that appears at runtime is how a webshell looks from outside.", cname, len(ev)),
				Count:    len(ev),
				Evidence: ev,
			})
		}
		for _, cname := range sortedKeys(scratch) {
			ev := scratch[cname]
			an.add(Indicator{
				ID:       "container.script-in-scratch",
				Verdict:  Suspicious,
				Title:    "A script or hidden file was written to a container's temporary directory",
				Detail:   fmt.Sprintf("Container %s has %d script(s) or hidden file(s) under /tmp, /var/tmp or /dev/shm in its writable layer. Some programs unpack helpers there; dropped tools land there too.", cname, len(ev)),
				Count:    len(ev),
				Evidence: ev,
			})
		}
	}

	// 2. Check processes running inside containers for web-user shells or scratch executables.
	if a, text, ok := an.b.one("container-top"); ok {
		for i, l := range lines(text) {
			f := strings.Split(l, "\t")
			if len(f) < 4 {
				continue
			}
			cname, user, cmd := f[0], f[2], f[3]
			cmdFields := strings.Fields(cmd)
			if len(cmdFields) == 0 {
				continue
			}
			prog := path.Base(cmdFields[0])
			if (webServerUsers[user] && shellish[prog]) || scratchPath(cmdFields[0]) {
				an.add(Indicator{
					ID:      "container.unusual-process",
					Verdict: Compromise,
					Title:   "A running container has a shell under a web account or a binary in a temporary path",
					Detail:  fmt.Sprintf("Container %s is running `%s` as %s. Web containers do not start interactive shells or run binaries from /tmp or /dev/shm.", cname, cmd, user),
					Evidence: []Evidence{{
						Artifact: a.Path,
						Line:     i + 1,
						Text:     l,
					}},
				})
			}
		}
	}

	// 3. Check container runtime inspect for host-root/docker.sock mounts combined with privileged/host-pid.
	if a, text, ok := an.b.one("container-inspect"); ok {
		var infos []containerInfo
		if err := json.Unmarshal([]byte(text), &infos); err == nil {
			for _, ci := range infos {
				var risky []string
				if ci.Privileged {
					risky = append(risky, "privileged")
				}
				if ci.PidMode == "host" {
					risky = append(risky, "pid=host")
				}
				for _, m := range ci.Mounts {
					src, _, _ := strings.Cut(m, ":")
					if src == "/" || src == "/etc" || src == "/root" || src == "/var/run/docker.sock" || src == "/run/docker.sock" {
						risky = append(risky, "mount "+m)
					}
				}
				if len(risky) >= 2 {
					an.add(Indicator{
						ID:      "container.host-access",
						Verdict: Suspicious,
						Title:   "A running container has broad host access",
						Detail:  fmt.Sprintf("Container %s (%s) runs with %s. A container with host mounts and elevated privileges can read or modify the host directly; verify it is an administration tool you deployed.", ci.Name, ci.Image, strings.Join(risky, ", ")),
						Evidence: []Evidence{{
							Artifact: a.Path,
							Text:     fmt.Sprintf("%s (%s): %s", ci.Name, ci.Image, strings.Join(risky, ", ")),
						}},
					})
				}
			}
		}
	}
}

// --- JSON access logs (Caddy / Traefik) & request size ---------------------

type caddyLogLine struct {
	TS      float64 `json:"ts"`
	Status  int     `json:"status"`
	Size    int64   `json:"size"`
	Request struct {
		RemoteIP string              `json:"remote_ip"`
		ClientIP string              `json:"client_ip"`
		Method   string              `json:"method"`
		URI      string              `json:"uri"`
		Headers  map[string][]string `json:"headers"`
	} `json:"request"`
}

type traefikLogLine struct {
	Time          string `json:"time"`
	StartUTC      string `json:"StartUTC"`
	ClientHost    string `json:"ClientHost"`
	RequestMethod string `json:"RequestMethod"`
	RequestPath   string `json:"RequestPath"`
	DownstreamSt  int    `json:"DownstreamStatus"`
	RequestSize   int64  `json:"RequestContentSize"`
}

// parseJSONWebHit parses Caddy or Traefik structured JSON HTTP access logs.
func parseJSONWebHit(line string, a Artifact, lineNo int, since time.Time) (hit, bool) {
	tLine := strings.TrimSpace(line)
	if !strings.HasPrefix(tLine, "{") {
		return hit{}, false
	}
	// Caddy JSON access log
	var cl caddyLogLine
	if err := json.Unmarshal([]byte(tLine), &cl); err == nil && cl.Request.Method != "" && cl.Request.URI != "" && cl.Status > 0 {
		ts := time.Unix(int64(cl.TS), int64((cl.TS-float64(int64(cl.TS)))*1e9)).UTC()
		if cl.TS == 0 || ts.Before(since) {
			return hit{}, false
		}
		ip := cl.Request.ClientIP
		if ip == "" {
			ip = cl.Request.RemoteIP
		}
		var reqSize int64
		if vals := cl.Request.Headers["Content-Length"]; len(vals) > 0 {
			reqSize, _ = strconv.ParseInt(vals[0], 10, 64)
		}
		return hit{
			ip:      ip,
			method:  cl.Request.Method,
			path:    cl.Request.URI,
			status:  cl.Status,
			reqSize: reqSize,
			t:       ts,
			at:      located{a, lineNo, line, ts},
		}, true
	}
	// Traefik JSON access log
	var tl traefikLogLine
	if err := json.Unmarshal([]byte(tLine), &tl); err == nil && tl.RequestMethod != "" && tl.RequestPath != "" && tl.DownstreamSt > 0 {
		rawTime := tl.StartUTC
		if rawTime == "" {
			rawTime = tl.Time
		}
		ts, err := time.Parse(time.RFC3339Nano, rawTime)
		if err != nil || ts.Before(since) {
			return hit{}, false
		}
		return hit{
			ip:      tl.ClientHost,
			method:  tl.RequestMethod,
			path:    tl.RequestPath,
			status:  tl.DownstreamSt,
			reqSize: tl.RequestSize,
			t:       ts.UTC(),
			at:      located{a, lineNo, line, ts.UTC()},
		}, true
	}
	return hit{}, false
}

// trailingReqSize extracts Apache %I / Nginx $request_length when appended
// at the end of a combined access log line (e.g. `"Mozilla/5.0" 65536 1200`
// or `"Mozilla/5.0" 65536 0.012`).
var trailingReqSizeRe = regexp.MustCompile(`" "[^"]*"\s+(\d+)(?:\s+[\d.]+)?\s*$`)

func parseTrailingReqSize(line string) int64 {
	m := trailingReqSizeRe.FindStringSubmatch(line)
	if m == nil {
		return 0
	}
	n, _ := strconv.ParseInt(m[1], 10, 64)
	return n
}

// --- audit EXECVE / PROCTITLE correlation ----------------------------------

var (
	auditMsgIDRe     = regexp.MustCompile(`msg=audit\((\d+\.\d+:\d+)\)`)
	auditExecveArgRe = regexp.MustCompile(`\ba\d+=(?:"([^"]*)"|([0-9A-Fa-f]+))`)
	auditProctitleRe = regexp.MustCompile(`\bproctitle=(?:"([^"]*)"|([0-9A-Fa-f]+))`)
)

// auditCommands maps audit event IDs (e.g. "1730000000.123:45") to the
// reconstructed command line from type=EXECVE or type=PROCTITLE lines.
func (an *analysis) auditCommands() map[string]string {
	cmds := map[string]string{}
	for _, a := range an.b.all("audit-log") {
		for _, l := range lines(an.b.text(a)) {
			idMatch := auditMsgIDRe.FindStringSubmatch(l)
			if idMatch == nil {
				continue
			}
			id := idMatch[1]
			switch {
			case strings.HasPrefix(l, "type=EXECVE "):
				matches := auditExecveArgRe.FindAllStringSubmatch(l, -1)
				if len(matches) == 0 {
					continue
				}
				args := make([]string, 0, len(matches))
				for _, m := range matches {
					if m[1] != "" {
						args = append(args, m[1])
					} else if decoded, err := hex.DecodeString(m[2]); err == nil {
						args = append(args, string(decoded))
					}
				}
				if len(args) > 0 {
					cmds[id] = strings.Join(args, " ")
				}
			case strings.HasPrefix(l, "type=PROCTITLE "):
				if _, exists := cmds[id]; exists {
					continue
				}
				if m := auditProctitleRe.FindStringSubmatch(l); m != nil {
					if m[1] != "" {
						cmds[id] = m[1]
					} else if decoded, err := hex.DecodeString(m[2]); err == nil {
						cmds[id] = strings.ReplaceAll(strings.TrimRight(string(decoded), "\x00"), "\x00", " ")
					}
				}
			}
		}
	}
	return cmds
}

// --- timeline enrichment (boots) -------------------------------------------

var journalBootRe = regexp.MustCompile(`^\s*(-?\d+)\s+([0-9a-f]{32})\s+\S+\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+\S+`)

func (an *analysis) timelineBoots() {
	a, text, ok := an.b.one("journal-boots")
	if !ok {
		return
	}
	for _, l := range lines(text) {
		m := journalBootRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		t, err := time.ParseInLocation("2006-01-02 15:04:05", m[3], time.Local)
		if err != nil {
			continue
		}
		an.event(t.UTC(), "boot", fmt.Sprintf("system boot %s (%s)", m[1], m[2][:8]), a.Path)
	}
}
