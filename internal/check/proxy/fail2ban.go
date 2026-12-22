package proxy

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

const defaultFail2banConfDir = "/etc/fail2ban"

func (c *Checker) fail2banDir() string {
	if c.Fail2banConfDir != "" {
		return c.Fail2banConfDir
	}
	return defaultFail2banConfDir
}

// auditScanProtection reports whether CrowdSec or fail2ban is installed without
// acting on scans of this proxy. A host with neither gets no finding here,
// because updates.fail2ban reports it. An unanswered systemctl is a coverage gap.
func (c *Checker) auditScanProtection(ctx context.Context, r platform.CommandRunner, cov *check.Coverage) []model.Finding {
	if loaded, _ := unitLoaded(ctx, r, "crowdsec.service"); loaded {
		for _, unit := range crowdsecBouncerUnits {
			if active, _ := unitLoaded(ctx, r, unit); active {
				return nil
			}
		}
		return []model.Finding{crowdsecNoBouncerFinding()}
	}

	installed, ok := unitLoaded(ctx, r, "fail2ban.service")
	if !ok {
		cov.Missed(0, "cannot tell whether fail2ban is installed; systemctl did not answer")
		return nil
	}
	if !installed {
		return nil
	}

	enabled, unread := c.nginxJailEnabled()
	if len(unread) > 0 {
		cov.Missed(0, "could not read "+strings.Join(unread, ", ")+
			"; fail2ban's jail configuration was not checked; re-run with sudo")
		return nil
	}
	if enabled {
		return nil
	}

	accessLog, errorLog := nginxLogDirectives(c.root())
	return []model.Finding{scanProtectionFinding(accessLog, errorLog)}
}

var crowdsecBouncerUnits = []string{
	"crowdsec-firewall-bouncer.service",
	"crowdsec-nftables-bouncer.service",
	"crowdsec-iptables-bouncer.service",
	"crowdsec-nginx-bouncer.service",
}

func crowdsecNoBouncerFinding() model.Finding {
	return model.NewFinding(
		"proxy.crowdsec-no-bouncer",
		"CrowdSec is installed, but no bouncer was found",
		model.SeverityMedium,
		model.SourceProxy,
		model.RemediationManual,
		model.WithDescription("CrowdSec finds attackers in the logs, but a separate program "+
			"called a bouncer has to block them. Hostveil found no firewall or nginx bouncer service "+
			"here, so the attackers CrowdSec finds may not be blocked."),
		model.WithHowToFix("Run `cscli bouncers list` to see whether another bouncer is "+
			"connected. If not, install one, for example `crowdsec-firewall-bouncer-nftables`, "+
			"`crowdsec-firewall-bouncer-iptables` or `crowdsec-nginx-bouncer` with `apt install`, "+
			"and check the list again."),
		model.WithWhyNoFix("The right bouncer depends on the firewall and the proxy you use, so "+
			"Hostveil leaves the choice to you."),
	)
}

// unitLoaded reports whether systemd has loaded the unit, and whether it answered
// at all. For a unit it does not know, systemctl exits 0 with another LoadState.
func unitLoaded(ctx context.Context, r platform.CommandRunner, unit string) (loaded, ok bool) {
	out, err := r.Run(ctx, "systemctl", "show", unit, "--property=LoadState")
	if err != nil {
		return false, false
	}
	return strings.Contains(string(out), "LoadState=loaded"), true
}

// nginxJailEnabled reads jail.d/*.conf, jail.local and jail.d/*.local in
// fail2ban's precedence order, so a later file overrides an earlier one. A value in
// the jail's own section beats [DEFAULT] whichever file comes last.
func (c *Checker) nginxJailEnabled() (enabled bool, unread []string) {
	dir := c.fail2banDir()
	jailD := filepath.Join(dir, "jail.d")

	var files []string
	confMatches, _ := filepath.Glob(filepath.Join(jailD, "*.conf"))
	sort.Strings(confMatches)
	files = append(files, confMatches...)

	localPath := filepath.Join(dir, "jail.local")
	if fi, err := os.Stat(localPath); err == nil && !fi.IsDir() {
		files = append(files, localPath)
	} else if err != nil && !os.IsNotExist(err) {
		unread = append(unread, localPath)
	}

	localMatches, _ := filepath.Glob(filepath.Join(jailD, "*.local"))
	sort.Strings(localMatches)
	files = append(files, localMatches...)

	if len(confMatches) == 0 && len(localMatches) == 0 {
		if _, err := os.ReadDir(jailD); err != nil && !os.IsNotExist(err) {
			unread = append(unread, jailD)
		}
	}

	jailSet, byDefault := false, false
	for _, f := range files {
		b, err := platform.ReadFileBounded(f, 1<<20)
		if err != nil {
			unread = append(unread, f)
			continue
		}
		if v, set := jailEnabledIn(string(b), "nginx-botsearch"); set {
			enabled, jailSet = v, true
		}
		if v, set := jailEnabledIn(string(b), "DEFAULT"); set {
			byDefault = v
		}
	}
	if !jailSet {
		enabled = byDefault
	}
	return enabled, unread
}

// jailEnabledIn returns the last `enabled` value in section, and whether section
// sets it at all.
func jailEnabledIn(body, section string) (val, set bool) {
	inSection := false
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if i := strings.IndexAny(trimmed, ";#"); i >= 0 {
			trimmed = strings.TrimSpace(trimmed[:i])
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inSection = trimmed == "["+section+"]"
			continue
		}
		if !inSection {
			continue
		}
		key, raw, ok := strings.Cut(trimmed, "=")
		if !ok || strings.TrimSpace(key) != "enabled" {
			continue
		}
		val, set = isTrue(strings.TrimSpace(raw)), true
	}
	return val, set
}

// nginxLogDirectives collects every access_log and error_log path. The fix needs
// them because fail2ban's packaged logpath covers only the default location.
func nginxLogDirectives(root string) (access, errorLog []string) {
	files, _ := nginxFiles(root)
	seenA, seenE := map[string]bool{}, map[string]bool{}
	for _, f := range files {
		b, err := platform.ReadFileBounded(f, 4<<20)
		if err != nil {
			continue
		}
		for _, st := range statements(string(b)) {
			if len(st) < 2 {
				continue
			}
			switch st[0] {
			case "access_log":
				if p := logTarget(st[1]); p != "" && !seenA[p] {
					seenA[p] = true
					access = append(access, p)
				}
			case "error_log":
				if p := logTarget(st[1]); p != "" && !seenE[p] {
					seenE[p] = true
					errorLog = append(errorLog, p)
				}
			}
		}
	}
	sort.Strings(access)
	sort.Strings(errorLog)
	return access, errorLog
}

func logTarget(v string) string {
	if v == "off" || strings.HasPrefix(v, "syslog:") {
		return ""
	}
	return v
}

func scanProtectionFinding(accessLog, errorLog []string) model.Finding {
	opts := []model.FindingOption{
		model.WithDescription(
			"fail2ban is installed, but its nginx-botsearch jail is off. That jail bans addresses " +
				"that keep asking for pages that do not exist, such as /wp-login.php or /phpmyadmin. " +
				"Bots do this to look for weak software."),
		model.WithHowToFix(
			"Create a file in /etc/fail2ban/jail.d/ with a `[nginx-botsearch]` section that sets " +
				"`enabled = true`, `backend = auto` and a `logpath` naming your nginx access and " +
				"error logs. Then run `fail2ban-client reload`."),
	}
	if len(accessLog) > 0 {
		opts = append(opts, model.WithEvidence("access-log", strings.Join(accessLog, ",")))
	}
	if len(errorLog) > 0 {
		opts = append(opts, model.WithEvidence("error-log", strings.Join(errorLog, ",")))
	}
	return model.NewFinding("proxy.no-scan-jail",
		"fail2ban does not watch this proxy for scans",
		model.SeverityMedium, model.SourceProxy, model.RemediationReview, opts...)
}
