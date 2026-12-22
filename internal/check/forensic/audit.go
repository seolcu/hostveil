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

// AuditRulesPath is where the fix writes its exec rule.
const AuditRulesPath = "/etc/audit/rules.d/90-hostveil-service-exec.rules"

// AuditKey tags the records of the fix's exec rule, for `ausearch -k` and the
// triage add-on.
const AuditKey = "hostveil-svc-exec"

// IdentityAuditRulesPath is where the fix writes its watch rules for the identity
// files.
const IdentityAuditRulesPath = "/etc/audit/rules.d/91-hostveil-identity.rules"

// IdentityAuditKey tags records produced by the identity watch rules.
const IdentityAuditKey = "hostveil-identity"

// identityWatchedPaths are the account, privilege and SSH files whose changes
// should leave an audit record.
var identityWatchedPaths = []string{
	"/etc/passwd",
	"/etc/shadow",
	"/etc/sudoers",
	"/etc/ssh/sshd_config",
}

var auditdShowArgv = []string{"systemctl", "show", "auditd.service", "--property=LoadState,ActiveState"}

var auditctlListArgv = []string{"auditctl", "-l"}

// webServerUsers are the accounts web servers and PHP-FPM run as on the supported
// distributions. A web application rarely starts programs, so recording every
// execve under these uids logs little on a healthy host.
var webServerUsers = []string{"www-data", "apache", "nginx", "http"}

// webServerBinaries show that a web server is installed. The account alone does
// not: Debian ships www-data on every host.
var webServerBinaries = []string{
	"/usr/sbin/apache2", "/usr/sbin/httpd", "/usr/sbin/nginx",
	"/usr/sbin/php-fpm*",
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
	passwd, found, _ := c.read("/etc/passwd")
	if !found {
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

// execRuleFor reports whether an `auditctl -l` listing records execve for the
// given user, by uid or name, or with an unfiltered rule.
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

// identityWatchFor reports whether an `auditctl -l` listing watches path for write
// or attribute changes.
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
		switch load {
		case "loaded":
			state = "installed but " + active
		case "masked":
			state = "masked, so it cannot start until you run `systemctl unmask auditd`"
		}
		return []model.Finding{model.NewFinding("forensic.auditd-missing",
			"The audit service is not running",
			model.SeverityLow, model.SourceForensic, model.RemediationManual,
			model.WithDescription("auditd, the Linux audit service, is "+state+". It can record "+
				"which programs run and who changes important files. Without it, there may be no "+
				"record of what an attacker did here."),
			model.WithHowToFix("Install auditd (`apt-get install auditd` or `dnf install audit`), "+
				"start it with `systemctl enable --now auditd` and scan again. Hostveil then offers "+
				"rules that record changes to account files and, if there is a web server, the "+
				"programs it starts."),
			model.WithEvidence("auditd", state),
		)}, true
	}

	listing, err := env.Runner.Run(ctx, auditctlListArgv[0], auditctlListArgv[1:]...)
	if err != nil {
		// auditctl needs root.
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
			"Changes to account, sudo and SSH settings are not recorded",
			model.SeverityLow, model.SourceForensic, model.RemediationReview,
			model.WithDescription("No audit rule records changes to "+
				strings.Join(missingIdentity, ", ")+". With such a rule, you can see which user "+
				"and which program changed one of these files, for example to add an account."),
			model.WithHowToFix("Create "+IdentityAuditRulesPath+" with a line `-w <path> -p wa -k "+
				IdentityAuditKey+"` for each file, then run `augenrules --load`."),
			model.WithEvidence("unwatched", strings.Join(missingIdentity, ", ")),
		))
	}

	users := c.serviceUsers()
	for _, u := range users {
		if execRuleFor(listingText, u) {
			continue
		}
		findings = append(findings, model.NewFinding("forensic.service-exec-unaudited",
			"Programs the web server starts are not recorded",
			model.SeverityLow, model.SourceForensic, model.RemediationReview,
			model.WithService(u.name),
			model.WithMetadata("service_uid", u.uid),
			model.WithDescription(fmt.Sprintf("This host has a web server, and no audit rule "+
				"records the programs its account %s (uid %s) starts. Most web applications never "+
				"start other programs. If an attacker breaks in through one, such a rule records "+
				"each command they run, with its time and arguments.", u.name, u.uid)),
			model.WithHowToFix(fmt.Sprintf("Create %s containing:\n\n    -a always,exit -F arch=b64 -S execve -F euid=%s -k %s\n"+
				"    -a always,exit -F arch=b32 -S execve -F euid=%s -k %s\n\nThen run `augenrules --load`. "+
				"To see the records, run `ausearch -k %s -i`.", AuditRulesPath, u.uid, AuditKey, u.uid, AuditKey, AuditKey)),
			model.WithEvidence("account", u.name+" (uid "+u.uid+")"),
		))
	}
	return findings, true
}
