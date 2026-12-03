package fix

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/seolcu/hostveil/internal/model"
)

func registerProxmox(r *Registry) {
	r.Register("proxmox.enterprise-repo-unsubscribed", buildProxmoxNoSubscription)
}

// enterpriseURI matches a Proxmox enterprise repository URI and captures the
// path after the host (debian/pve, debian/ceph-squid, ...).
var enterpriseURI = regexp.MustCompile(`https?://enterprise\.proxmox\.com/(debian/[A-Za-z0-9._-]+)`)

// enterpriseComponent is the component name on the same line or stanza:
// pve-enterprise for PVE, enterprise for Ceph.
var enterpriseComponent = regexp.MustCompile(`(^|[ \t])(pve-enterprise|enterprise)([ \t]*\r?\n?$|[ \t])`)

// buildProxmoxNoSubscription rewrites the one enterprise source file in place
// to the no-subscription repository: the same path on download.proxmox.com,
// with the enterprise component replaced. It is one file, signed by the same
// Proxmox release key, so it is one edit with a checkpoint, which is what
// the two-step "disable one, add the other" it used to be declined for was
// not.
func buildProxmoxNoSubscription(f model.Finding) (Fix, error) {
	p := f.Evidence["sources"]
	if p == "" || strings.Contains(p, ", ") {
		return Fix{}, fmt.Errorf("finding %s does not name exactly one source file", f.ID)
	}
	return Fix{Label: "Switch to the no-subscription repository", Kind: model.RemediationReview, IndividualOnly: true,
		Actions: []Action{{
			Label: "Rewrite " + p + " to the pve-no-subscription repository",
			Benefit: "apt can reach Proxmox's packages again, so the kernel, QEMU and the management stack start " +
				"receiving the security updates that have been silently refused.",
			Warning: "The no-subscription repository is the one Proxmox describes as less tested than enterprise and " +
				"not recommended for production. The next `apt full-upgrade` may bring a lot of Proxmox packages at " +
				"once, after months of none: run it while you can reboot. If you have a subscription, add the key " +
				"instead (`pvesubscription set <key>`) and roll this back. The edit has a checkpoint.",
			Kind: ActionEdit, Path: p,
			Transform: func(in []byte) ([]byte, error) {
				out, changed := rewriteProxmoxEnterprise(in)
				if !changed {
					return nil, fmt.Errorf("%s no longer names the enterprise repository; re-scan before fixing", p)
				}
				return out, nil
			},
		}}}, nil
}

func replaceEnterpriseComponent(line string) string {
	return enterpriseComponent.ReplaceAllStringFunc(line, func(s string) string {
		if strings.Contains(s, "pve-enterprise") {
			return strings.Replace(s, "pve-enterprise", "pve-no-subscription", 1)
		}
		return strings.Replace(s, "enterprise", "no-subscription", 1)
	})
}

// rewriteProxmoxEnterprise scopes URI and component rewrites to active
// matching deb lines or deb822 stanzas, leaving comments and unrelated
// repositories untouched.
func rewriteProxmoxEnterprise(in []byte) ([]byte, bool) {
	lines := strings.SplitAfter(string(in), "\n")
	changed := false

	// Group into stanzas separated by blank/whitespace-only lines while keeping
	// every original line ending intact.
	rewriteStanza := func(start, end int) {
		deb822Match := false
		deb822Disabled := false
		field := ""
		for i := start; i < end; i++ {
			trimmed := strings.TrimSpace(lines[i])
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if strings.HasPrefix(trimmed, "deb ") || strings.HasPrefix(trimmed, "deb\t") {
				if enterpriseURI.MatchString(lines[i]) {
					lines[i] = enterpriseURI.ReplaceAllString(lines[i], "http://download.proxmox.com/$1")
					lines[i] = replaceEnterpriseComponent(lines[i])
					changed = true
				}
				continue
			}
			if strings.HasPrefix(lines[i], " ") || strings.HasPrefix(lines[i], "\t") {
				if field == "uris" && enterpriseURI.MatchString(lines[i]) {
					deb822Match = true
				}
				continue
			}
			k, v, ok := strings.Cut(lines[i], ":")
			if !ok {
				continue
			}
			field = strings.ToLower(strings.TrimSpace(k))
			switch field {
			case "uris":
				if enterpriseURI.MatchString(v) {
					deb822Match = true
				}
			case "enabled":
				switch strings.ToLower(strings.TrimSpace(v)) {
				case "no", "false":
					deb822Disabled = true
				}
			}
		}
		if !deb822Match || deb822Disabled {
			return
		}
		field = ""
		for i := start; i < end; i++ {
			trimmed := strings.TrimSpace(lines[i])
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if strings.HasPrefix(lines[i], " ") || strings.HasPrefix(lines[i], "\t") {
				switch field {
				case "uris":
					lines[i] = enterpriseURI.ReplaceAllString(lines[i], "http://download.proxmox.com/$1")
				case "components":
					lines[i] = replaceEnterpriseComponent(lines[i])
				}
				continue
			}
			k, v, ok := strings.Cut(lines[i], ":")
			if !ok {
				continue
			}
			field = strings.ToLower(strings.TrimSpace(k))
			switch field {
			case "uris":
				lines[i] = k + ":" + enterpriseURI.ReplaceAllString(v, "http://download.proxmox.com/$1")
			case "components":
				lines[i] = k + ":" + replaceEnterpriseComponent(v)
			}
		}
		changed = true
	}

	stanzaStart := 0
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			if stanzaStart < i {
				rewriteStanza(stanzaStart, i)
			}
			stanzaStart = i + 1
		}
	}
	if stanzaStart < len(lines) {
		rewriteStanza(stanzaStart, len(lines))
	}
	return []byte(strings.Join(lines, "")), changed
}
