// Package proxmox audits a Proxmox VE host: who can reach the management
// interface, whether root@pam has a second factor, whether the enabled package
// repository delivers updates, and how isolated its LXC guests are.
//
// Missing packet filtering is the firewall domain's finding, and SSH root login
// is the ssh domain's.
package proxmox

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// Checker reports weaknesses in a Proxmox VE host's own configuration.
type Checker struct {
	// Root prefixes every path read, so a test can use a fake /etc. "" and "/" both
	// mean the real host.
	Root string
}

// New returns a checker reading the host's own files.
func New() *Checker { return &Checker{} }

// Source identifies the Proxmox VE domain.
func (*Checker) Source() model.Source { return model.SourceProxmox }

func (c *Checker) path(p string) string {
	if c.Root == "" {
		return p
	}
	return filepath.Join(c.Root, p)
}

// Available requires /etc/pve, the cluster filesystem every PVE node mounts.
// Nothing on macOS mounts it, so platform.AuditableOS is not consulted.
func (c *Checker) Available(context.Context, platform.Env) (bool, string) {
	if fi, err := os.Stat(c.path("/etc/pve")); err == nil && fi.IsDir() {
		return true, ""
	}
	return false, "not a Proxmox VE host (no /etc/pve)"
}

// Check audits each surface and reports the ones it could not read.
func (c *Checker) Check(ctx context.Context, env platform.Env) ([]model.Finding, error) {
	var cov check.Coverage
	var out []model.Finding

	if f, gap := c.auditWebUI(); gap != "" {
		cov.Missed(1, gap)
	} else {
		cov.Covered(1)
		out = append(out, f...)
	}

	if f, gap := c.auditRootTFA(); gap != "" {
		cov.Missed(1, gap)
	} else {
		cov.Covered(1)
		out = append(out, f...)
	}

	if f, gap := c.auditRepos(ctx, env.Runner); gap != "" {
		cov.Missed(1, gap)
	} else {
		cov.Covered(1)
		out = append(out, f...)
	}

	lxc, gap := c.auditLXC()
	out = append(out, lxc...)
	if gap != "" {
		cov.Missed(1, gap)
	} else {
		cov.Covered(1)
	}

	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, cov.Err()
}

const pveproxyDefaults = "/etc/default/pveproxy"

// auditWebUI decides whether pveproxy answers anyone who can route to it. By
// default it listens on the wildcard address and allows an address no ACL
// matches. ALLOW_FROM alone restricts nothing: it only overrides DENY_FROM, and
// under the default POLICY an address matching neither is let in.
func (c *Checker) auditWebUI() ([]model.Finding, string) {
	path := c.path(pveproxyDefaults)
	vars := map[string]string{}
	b, err := platform.ReadFileBounded(path, 1<<20)
	switch {
	case err == nil:
		vars = shellVars(string(b))
	case os.IsNotExist(err):
		// Absent is the package default.
	default:
		return nil, "could not read " + pveproxyDefaults + "; the web interface's access list was not checked"
	}

	if ip := strings.Trim(strings.TrimSpace(vars["LISTEN_IP"]), "[]"); ip != "" && !isWildcardIP(ip) {
		return nil, ""
	}
	allow := vars["ALLOW_FROM"]
	restricted := allow != "" && !coversEverything(allow) &&
		(strings.EqualFold(vars["POLICY"], "deny") || coversEverything(vars["DENY_FROM"]))
	if restricted {
		return nil, ""
	}

	opts := []model.FindingOption{
		model.WithDescription(
			"The web interface and API on port 8006 accept logins from every machine that can " +
				"reach this host. Whoever logs in as an administrator controls all guests, all disks " +
				"and the host itself. The usual account, root@pam, uses the host's root password."),
		model.WithHowToFix(
			"In " + pveproxyDefaults + ", set `ALLOW_FROM=\"192.168.1.0/24\"` with your own network, " +
				"`DENY_FROM=\"all\"` and `POLICY=\"allow\"`, then run `systemctl restart pveproxy`. A " +
				"wrong network locks you out of the web interface. A firewall rule for port 8006 " +
				"also works. On a single node you can set `LISTEN_IP` instead, but in a cluster that " +
				"can stop the nodes from reaching each other."),
		model.WithEvidence("port", "8006"),
	}
	if err == nil {
		opts = append(opts, model.WithEvidence("config", path))
	} else {
		opts = append(opts, model.WithEvidence("config", pveproxyDefaults+" (absent: package defaults)"))
	}
	for _, k := range []string{"ALLOW_FROM", "DENY_FROM", "POLICY"} {
		if v, ok := vars[k]; ok {
			opts = append(opts, model.WithEvidence(strings.ToLower(k), v))
		}
	}
	return []model.Finding{model.NewFinding("proxmox.webui-open",
		"The Proxmox VE web interface accepts logins from any address",
		model.SeverityMedium, model.SourceProxmox, model.RemediationManual, opts...)}, ""
}

// isWildcardIP reports whether an explicit LISTEN_IP still binds every address.
func isWildcardIP(ip string) bool {
	switch ip {
	case "0.0.0.0", "::", "::0", "*":
		return true
	default:
		return false
	}
}

// coversEverything reports whether a pveproxy address list names all addresses.
func coversEverything(list string) bool {
	for _, f := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		switch strings.ToLower(f) {
		case "all", "0/0", "0.0.0.0/0", "::/0":
			return true
		}
	}
	return false
}

// shellVars reads KEY=value assignments from a file a shell script sources,
// removing one layer of quoting.
func shellVars(body string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.ContainsAny(k, " \t") {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		} else if i := strings.Index(v, " #"); i >= 0 {
			v = strings.TrimSpace(v[:i])
		}
		out[k] = v
	}
	return out
}

const tfaConfig = "/etc/pve/priv/tfa.cfg"

// tfaEntry is one registered factor. proxmox-tfa omits `enable` when it is true.
type tfaEntry struct {
	Enable *bool `json:"enable"`
}

func (e tfaEntry) on() bool { return e.Enable == nil || *e.Enable }

// tfaUser holds the factor lists of proxmox-tfa's TfaUserData. Recovery codes are
// left out: root with only those still logs in with a password alone.
type tfaUser struct {
	TOTP     []tfaEntry `json:"totp"`
	U2F      []tfaEntry `json:"u2f"`
	WebAuthn []tfaEntry `json:"webauthn"`
	Yubico   []tfaEntry `json:"yubico"`
}

func (u tfaUser) factors() int {
	n := 0
	for _, list := range [][]tfaEntry{u.TOTP, u.U2F, u.WebAuthn, u.Yubico} {
		for _, e := range list {
			if e.on() {
				n++
			}
		}
	}
	return n
}

// auditRootTFA reports root@pam logging in with a password alone. Only root can
// read /etc/pve/priv, so an unreadable file is a coverage gap.
func (c *Checker) auditRootTFA() ([]model.Finding, string) {
	b, err := platform.ReadFileBounded(c.path(tfaConfig), 4<<20)
	var users map[string]tfaUser
	switch {
	case err == nil:
		var cfg struct {
			Users map[string]tfaUser `json:"users"`
		}
		if jerr := json.Unmarshal(b, &cfg); jerr != nil {
			return nil, "could not parse " + tfaConfig + "; root's second factor was not checked"
		}
		users = cfg.Users
	case os.IsNotExist(err):
		// Written on the first enrolment, so no file means no account has a factor.
	default:
		return nil, "could not read " + tfaConfig + "; root's second factor was not checked; re-run with sudo"
	}
	if users["root@pam"].factors() > 0 {
		return nil, ""
	}
	return []model.Finding{model.NewFinding("proxmox.root-no-tfa",
		"root@pam logs in to Proxmox VE with only a password",
		model.SeverityMedium, model.SourceProxmox, model.RemediationManual,
		model.WithDescription(
			"root@pam has no second factor, such as a code from an app or a security key. Anyone "+
				"who learns the host's root password can control the host and every guest."),
		model.WithHowToFix(
			"Log in as root@pam, open Datacenter, then Permissions, then Two Factor, and add an "+
				"authenticator app (TOTP) or a security key (WebAuthn). Create recovery keys and "+
				"keep them outside this host. For daily work, use a separate admin account with its "+
				"own second factor."),
		model.WithEvidence("user", "root@pam"),
		model.WithEvidence("config", tfaConfig),
	)}, ""
}

const enterpriseHost = "enterprise.proxmox.com"

// auditRepos reports an enterprise repository enabled without an active
// subscription, the state a PVE install starts in. The mirror answers 401 and
// Proxmox's own security updates stop, while Debian's keep arriving. The updates
// domain cannot see this, because it counts from the lists apt did fetch.
func (c *Checker) auditRepos(ctx context.Context, r platform.CommandRunner) ([]model.Finding, string) {
	enabled, unread := c.enterpriseSources()
	if len(unread) > 0 {
		return nil, "could not read " + strings.Join(unread, ", ") + "; the package sources were not checked"
	}
	if len(enabled) == 0 {
		return nil, ""
	}

	if !platform.Has(r, "pvesubscription") {
		return nil, "an enterprise repository is enabled, but pvesubscription is not installed; " +
			"whether a subscription covers this host was not checked"
	}
	outb, err := r.Run(ctx, "pvesubscription", "get")
	if err != nil {
		return nil, "`pvesubscription get` failed; whether this host can use the enterprise repository was not checked"
	}
	status := ""
	for _, line := range strings.Split(string(outb), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == "status" {
			status = strings.ToLower(strings.TrimSpace(v))
		}
	}
	if status == "" {
		return nil, "`pvesubscription get` printed no status; whether this host can use the enterprise repository was not checked"
	}
	if status == "active" {
		return nil, ""
	}
	// The fix rewrites one file. PVE's and Ceph's sources are two.
	kind, why := model.RemediationReview, ""
	if len(enabled) != 1 {
		kind, why = model.RemediationManual, "The enterprise repository is enabled in "+
			strconv.Itoa(len(enabled))+" files, and Hostveil changes only one file per fix."
	}
	return []model.Finding{model.NewFinding("proxmox.enterprise-repo-unsubscribed",
		"Proxmox's enterprise repository refuses this host",
		model.SeverityMedium, model.SourceProxmox, kind, model.WithWhyNoFix(why),
		model.WithDescription(
			"The enterprise repository is enabled ("+strings.Join(enabled, ", ")+"), but the "+
				"subscription status is \""+status+"\", so the repository refuses this host. Unless "+
				"another Proxmox repository is enabled, Proxmox's own packages, including the kernel "+
				"and QEMU, get no updates. Debian's updates still arrive, so the host can look up to "+
				"date when it is not."),
		model.WithHowToFix(
			"If you have a subscription, add it with `pvesubscription set <key>`. If not, turn "+
				"the enterprise repository off (`Enabled: no` in its .sources file, or comment out "+
				"its line in the .list file) and add the pve-no-subscription repository for your "+
				"release. Then run `apt update && apt full-upgrade`. You can also change both "+
				"repositories in the web interface, on the Repositories page of the node."),
		model.WithEvidence("status", status),
		model.WithEvidence("sources", strings.Join(enabled, ", ")),
	)}, ""
}

// enterpriseSources returns the apt source files that enable PVE's or Ceph's
// enterprise repository, in the one-line format (PVE 8) or deb822 (PVE 9).
func (c *Checker) enterpriseSources() (enabled, unread []string) {
	files := []string{c.path("/etc/apt/sources.list")}
	for _, pat := range []string{"*.list", "*.sources"} {
		m, _ := filepath.Glob(c.path(filepath.Join("/etc/apt/sources.list.d", pat)))
		files = append(files, m...)
	}
	for _, f := range files {
		b, err := platform.ReadFileBounded(f, 1<<20)
		if err != nil {
			if !os.IsNotExist(err) {
				unread = append(unread, f)
			}
			continue
		}
		var on bool
		if strings.HasSuffix(f, ".sources") {
			on = deb822Enables(string(b))
		} else {
			on = oneLineEnables(string(b))
		}
		if on {
			enabled = append(enabled, strings.TrimPrefix(f, strings.TrimSuffix(c.Root, "/")))
		}
	}
	sort.Strings(enabled)
	return enabled, unread
}

func oneLineEnables(body string) bool {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "deb ") && strings.Contains(line, enterpriseHost) {
			return true
		}
	}
	return false
}

// deb822Enables reads stanzas separated by blank or whitespace-only lines. Each
// one is on unless it says `Enabled: no`.
func deb822Enables(body string) bool {
	for _, stanza := range splitDeb822Stanzas(body) {
		uris, off := false, false
		field := ""
		for _, line := range strings.Split(stanza, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			// A field may continue on indented lines, and a URI there has a colon of its
			// own, so it must not be read as a key.
			if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
				if field == "uris" && strings.Contains(line, enterpriseHost) {
					uris = true
				}
				continue
			}
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			field = strings.ToLower(strings.TrimSpace(k))
			switch field {
			case "uris":
				uris = strings.Contains(v, enterpriseHost)
			case "enabled":
				switch strings.ToLower(strings.TrimSpace(v)) {
				case "no", "false":
					off = true
				}
			}
		}
		if uris && !off {
			return true
		}
	}
	return false
}

func splitDeb822Stanzas(body string) []string {
	var stanzas []string
	var cur []string
	for _, line := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			if len(cur) > 0 {
				stanzas = append(stanzas, strings.Join(cur, "\n"))
				cur = nil
			}
			continue
		}
		cur = append(cur, line)
	}
	if len(cur) > 0 {
		stanzas = append(stanzas, strings.Join(cur, "\n"))
	}
	return stanzas
}
