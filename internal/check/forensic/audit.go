package forensic

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// AuditRulesPath is where the fix writes its rule; exported for the fix
// package, which renders the rule from the finding's uid metadata.
const AuditRulesPath = "/etc/audit/rules.d/90-hostveil-service-exec.rules"

// AuditKey tags the records the fix's rule produces, so `ausearch -k` and
// the triage add-on can find them.
const AuditKey = "hostveil-svc-exec"

// IdentityAuditRulesPath is where the fix writes watch rules for account,
// sudoers, and SSH daemon configuration files.
const IdentityAuditRulesPath = "/etc/audit/rules.d/91-hostveil-identity.rules"

// IdentityAuditKey tags records produced by the identity watch rules.
const IdentityAuditKey = "hostveil-identity"

// identityWatchedPaths are the core identity and privilege files whose
// modifications should always leave an audit record.
var identityWatchedPaths = []string{
	"/etc/passwd",
	"/etc/shadow",
	"/etc/sudoers",
	"/etc/ssh/sshd_config",
}

var auditdShowArgv = []string{"systemctl", "show", "auditd.service", "--property=LoadState,ActiveState"}

var auditctlListArgv = []string{"auditctl", "-l"}

// webServerUsers are the accounts web servers and PHP-FPM run as on the
// distributions Hostveil supports. A web application served by one of them
// has no reason to start programs, which is what makes recording every
// execve under that uid both cheap and decisive: on a healthy host the log
// stays empty, and a webshell's first command is a record.
var webServerUsers = []string{"www-data", "apache", "nginx", "http"}

// webServerBinaries are what shows a web server is installed at all. Debian
// ships www-data on every host whether or not anything runs as it, so the
// account alone proves nothing.
var webServerBinaries = []string{
	"/usr/sbin/apache2", "/usr/sbin/httpd", "/usr/sbin/nginx",
	"/usr/sbin/php-fpm*", "/usr/sbin/php-fpm[0-9]*",
}

type serviceUser struct{ name, uid string }

func (c *Checker) serviceUsers() []serviceUser {
	installed := false
	for _, pat := range webServerBinaries {
		if m, _ := filepath.Glob(c.path(pat)); len(m) > 0 {
			installed = true
			break
		}
	}
	if !installed {
		return nil
	}
	passwd, ok := c.read("/etc/passwd")
	if !ok {
		return nil
	}
	var out []serviceUser
	for _, line := range strings.Split(passwd, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 3 {
			continue
		}
		for _, n := range webServerUsers {
			if f[0] == n {
				out = append(out, serviceUser{name: f[0], uid: f[2]})
			}
		}
	}
	return out
}

var (
	auditNeverRule = regexp.MustCompile(`-a\s+(?:never,\S+|\S+,never)(?:\s|$)`)
	auditExecve    = regexp.MustCompile(`-S\s+(?:\S*,)?execve(?:,|\s|$)`)
	auditUIDFilter = regexp.MustCompile(`-F\s+(?:e|a|s|fs)?uid(?:=|!=|<|>|<=|>=)`)
)

// execRuleFor reports whether an auditctl -l listing records execve for
// the given user, by uid or by name (as auid, uid or euid), or via an
// unfiltered execve rule. Suppression rules (-a never,exit) are excluded.
func execRuleFor(listing string, u serviceUser) bool {
	who := regexp.MustCompile(`-F\s+(?:e|a)?uid=(?:` + regexp.QuoteMeta(u.uid) + `|` + regexp.QuoteMeta(u.name) + `)(?:\s|$)`)
	for _, line := range strings.Split(listing, "\n") {
		if auditNeverRule.MatchString(line) || !auditExecve.MatchString(line) {
			continue
		}
		if who.MatchString(line) || !auditUIDFilter.MatchString(line) {
			return true
		}
	}
	return false
}

// identityWatchFor reports whether an auditctl -l listing watches path for
// write or attribute changes (-w <path> -p ...w... or -F path=<path>).
func identityWatchFor(listing, path string) bool {
	q := regexp.QuoteMeta(path)
	watchRe := regexp.MustCompile(`(?:-w\s+|-F\s+path=)` + q + `(?:\s|$)`)
	permRe := regexp.MustCompile(`(?:-p\s+|-F\s+perm=)\S*[wa]\S*`)
	for _, line := range strings.Split(listing, "\n") {
		if auditNeverRule.MatchString(line) {
			continue
		}
		if watchRe.MatchString(line) && permRe.MatchString(line) {
			return true
		}
	}
	return false
}

func (c *Checker) checkAudit(ctx context.Context, env platform.Env) ([]model.Finding, bool) {
	if env.ServiceManager != platform.SMSystemd {
		return nil, true
	}
	out, err := env.Runner.Run(ctx, auditdShowArgv[0], auditdShowArgv[1:]...)
	if err != nil {
		return nil, false
	}
	load := platform.ShowProperty(string(out), "LoadState")
	active := platform.ShowProperty(string(out), "ActiveState")
	if load != "loaded" || active != "active" {
		state := "not installed"
		if load == "loaded" {
			state = "installed but " + active
		}
		return []model.Finding{model.NewFinding("forensic.auditd-missing",
			"Nothing records which programs run on this host",
			model.SeverityLow, model.SourceForensic, model.RemediationManual,
			model.WithDescription("The Linux audit daemon is "+state+", so the kernel's record of who ran what is "+
				"not kept anywhere. When a web application is exploited, the attacker's first commands run as the "+
				"web server's account, and without auditing, the only trace of them is whatever they chose not to delete."),
			model.WithHowToFix("Install and start auditd (`apt-get install auditd` or `dnf install audit`, then "+
				"`systemctl enable --now auditd`) and run Hostveil again: it will offer the rules that record what "+
				"your web server's account executes."),
			model.WithEvidence("auditd", state),
		)}, true
	}

	listing, err := env.Runner.Run(ctx, auditctlListArgv[0], auditctlListArgv[1:]...)
	if err != nil {
		// auditctl needs root; a non-root scan cannot see the rules.
		return nil, false
	}
	listingText := string(listing)
	var findings []model.Finding

	var missingIdentity []string
	for _, p := range identityWatchedPaths {
		if c.exists(p) && !identityWatchFor(listingText, p) {
			missingIdentity = append(missingIdentity, p)
		}
	}
	if len(missingIdentity) > 0 {
		findings = append(findings, model.NewFinding("forensic.audit-identity-unaudited",
			"Changes to account, sudo, or SSH config files are not audited",
			model.SeverityLow, model.SourceForensic, model.RemediationReview,
			model.WithDescription("auditd is running, and no watch rule records writes to "+strings.Join(missingIdentity, ", ")+
				". When an intruder adds an account, edits sudoers, or alters sshd_config, these watches record which process and user made the change."),
			model.WithHowToFix("Create "+IdentityAuditRulesPath+" with `-w <path> -p wa -k "+IdentityAuditKey+"` for each path and run `augenrules --load`."),
			model.WithEvidence("unwatched", strings.Join(missingIdentity, ", ")),
		))
	}

	users := c.serviceUsers()
	for _, u := range users {
		if execRuleFor(listingText, u) {
			continue
		}
		findings = append(findings, model.NewFinding("forensic.service-exec-unaudited",
			"Programs started by the web server's account are not recorded",
			model.SeverityLow, model.SourceForensic, model.RemediationReview,
			model.WithService(u.name),
			model.WithMetadata("service_uid", u.uid),
			model.WithDescription(fmt.Sprintf("A web server is installed and runs as %s (uid %s), and no audit rule "+
				"records the programs that account starts. A web application almost never starts programs, so on a "+
				"healthy host such a rule records nothing; after a remote-code-execution bug it records the attacker's "+
				"first command, with its time and arguments.", u.name, u.uid)),
			model.WithHowToFix(fmt.Sprintf("Create %s containing:\n\n    -a always,exit -F arch=b64 -S execve -F euid=%s -k %s\n"+
				"    -a always,exit -F arch=b32 -S execve -F euid=%s -k %s\n\nthen run `augenrules --load`. "+
				"Review the records with `ausearch -k %s -i`.", AuditRulesPath, u.uid, AuditKey, u.uid, AuditKey, AuditKey)),
			model.WithEvidence("account", u.name+" (uid "+u.uid+")"),
		))
	}
	return findings, true
}
