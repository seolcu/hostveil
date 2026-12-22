package proxmox

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

const pveLXCDir = "/etc/pve/lxc"

// auditLXC inspects the LXC guest configs. A missing directory means this node
// has no LXC containers.
func (c *Checker) auditLXC() ([]model.Finding, string) {
	dir := c.path(pveLXCDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ""
		}
		return nil, "could not read " + pveLXCDir + " (" + err.Error() + ")"
	}

	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	var out []model.Finding
	var unread []string
	for _, name := range names {
		p := filepath.Join(dir, name)
		data, err := platform.ReadFileBounded(p, 1<<20)
		if err != nil {
			if !check.Absent(err) { // a container destroyed since the listing is gone
				unread = append(unread, name)
			}
			continue
		}
		ctid := strings.TrimSuffix(name, ".conf")
		out = append(out, auditLXCConfig(ctid, p, data)...)
	}
	if len(unread) > 0 {
		return out, "could not read " + check.ListPaths(unread) + " in " + pveLXCDir + "; those containers were not checked"
	}
	return out, ""
}

func auditLXCConfig(ctid, path string, data []byte) []model.Finding {
	unprivileged := false
	var hostname string
	var features string
	var unconfinedAppArmor bool

	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// A [snapshot-name] section starts here; only the current config counts.
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			break
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch key {
		case "unprivileged":
			unprivileged = val == "1" || strings.EqualFold(val, "true")
		case "hostname":
			hostname = val
		case "features":
			features = val
		case "lxc.apparmor.profile":
			if strings.EqualFold(val, "unconfined") {
				unconfinedAppArmor = true
			}
		}
	}

	subject := "lxc/" + ctid
	if hostname != "" {
		subject = "lxc/" + ctid + " (" + hostname + ")"
	}

	var out []model.Finding
	if !unprivileged {
		out = append(out, model.NewFinding(
			"proxmox.lxc-privileged",
			"Proxmox LXC container runs in privileged mode",
			model.SeverityHigh,
			model.SourceProxmox,
			model.RemediationManual,
			model.WithService(subject),
			model.WithDescription("Root in this container is also root on the Proxmox host, "+
				"because its config does not set `unprivileged: 1`. An attacker who breaks out of "+
				"the container controls the host."),
			model.WithHowToFix("Back up container "+ctid+" with `vzdump "+ctid+"` and restore it "+
				"as a new, unprivileged one with `pct restore <newid> <archive> --unprivileged 1`. "+
				"Test the new container before you delete the old one."),
			model.WithEvidence("ctid", ctid),
			model.WithEvidence("config", path),
		))
	}

	var risky []string
	if !unprivileged && features != "" {
		for _, part := range strings.Split(features, ",") {
			k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
			if (k == "nesting" && v == "1") || (k == "mount" && v != "") {
				risky = append(risky, strings.TrimSpace(part))
			}
		}
	}
	if unconfinedAppArmor {
		risky = append(risky, "lxc.apparmor.profile=unconfined")
	}
	if len(risky) > 0 {
		out = append(out, model.NewFinding(
			"proxmox.lxc-weak-isolation",
			"Proxmox LXC container turns off isolation",
			model.SeverityMedium,
			model.SourceProxmox,
			model.RemediationManual,
			model.WithService(subject),
			model.WithDescription("The config of "+subject+" contains "+
				strings.Join(risky, ", ")+". This gives the container more access to the host's "+
				"kernel, which makes it easier for an attacker to break out."),
			model.WithHowToFix("Remove `lxc.apparmor.profile: unconfined`, and turn off "+
				"`nesting=1` and `mount=` if the container is privileged. If it needs them, for "+
				"example to run Docker, move that work to a VM or an unprivileged container."),
			model.WithEvidence("ctid", ctid),
			model.WithEvidence("config", path),
			model.WithEvidence("settings", strings.Join(risky, ", ")),
		))
	}
	return out
}
