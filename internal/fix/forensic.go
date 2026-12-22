package fix

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/seolcu/hostveil/internal/model"
)

// registerForensic registers the forensic-readiness fixes. They are all Review,
// because each has a cost only the operator can weigh: a persistent journal and
// longer rotation use disk, and an audit rule on a web application that starts
// programs fills the audit log.
func registerForensic(r *Registry) {
	r.Register("forensic.journald-volatile", buildJournaldPersistent)
	r.Register("forensic.journald-retention", buildJournaldRetention)
	r.Register("forensic.service-exec-unaudited", buildServiceExecAudit)
	r.Register("forensic.audit-identity-unaudited", buildIdentityAudit)
	r.Register("forensic.logrotate-short", buildLogrotateLonger)
}

var journaldRestart = [][]string{{"systemctl", "restart", "systemd-journald"}}

func journaldDropInFix(f model.Finding, key, value, label, benefit, warning string) (Fix, error) {
	p := f.Metadata["journald_dropin"]
	if p == "" {
		return Fix{}, fmt.Errorf("Hostveil found no file name under /etc/systemd/journald.conf.d/ "+
			"that journald would read last, so a file written for %s would be overridden", f.ID)
	}
	return Fix{
		FindingID: f.ID,
		Label:     label,
		Kind:      model.RemediationReview,
		Actions: []Action{{
			Label:           "Set " + key + "=" + value + " in " + p + " and restart journald",
			Benefit:         benefit,
			Warning:         warning + " " + canRollBack,
			Kind:            ActionEdit,
			Path:            p,
			CreateIfMissing: true,
			Transform:       setINIKey("Journal", key, value),
			AfterWrite:      journaldRestart,
		}},
	}, nil
}

func buildJournaldPersistent(f model.Finding) (Fix, error) {
	return journaldDropInFix(f, "Storage", "persistent",
		"Keep the system log across reboots",
		"You can still look up logins, service starts and errors from before a reboot.",
		"The log now uses disk space under /var/log/journal, by default at most 10% of that "+
			"filesystem and never more than 4 GB. SystemMaxUse changes this limit.")
}

func buildJournaldRetention(f model.Finding) (Fix, error) {
	return journaldDropInFix(f, "MaxRetentionSec", "90day",
		"Keep system log entries for 90 days",
		"You can look back up to 90 days, which helps when a break-in is noticed late.",
		"The log uses more disk space but stays within its size limit (SystemMaxUse).")
}

// setINIKey sets key=value in [section] of a systemd-style INI file,
// replacing an existing assignment in that section or appending one.
func setINIKey(section, key, value string) func([]byte) ([]byte, error) {
	line := key + "=" + value
	return func(in []byte) ([]byte, error) {
		lines := strings.Split(strings.TrimRight(string(in), "\n"), "\n")
		if len(strings.TrimSpace(string(in))) == 0 {
			return []byte("[" + section + "]\n" + line + "\n"), nil
		}
		cur, last := "", -1
		for i, l := range lines {
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, "[") {
				cur = strings.Trim(t, "[]")
				continue
			}
			if cur != section {
				continue
			}
			last = i
			if k, _, ok := strings.Cut(t, "="); ok && strings.TrimSpace(k) == key {
				lines[i] = line
				return []byte(strings.Join(lines, "\n") + "\n"), nil
			}
		}
		if last < 0 {
			for i, l := range lines {
				if strings.TrimSpace(l) == "["+section+"]" {
					last = i
				}
			}
		}
		if last < 0 {
			return []byte(strings.Join(lines, "\n") + "\n\n[" + section + "]\n" + line + "\n"), nil
		}
		out := append([]string{}, lines[:last+1]...)
		out = append(out, line)
		out = append(out, lines[last+1:]...)
		return []byte(strings.Join(out, "\n") + "\n"), nil
	}
}

// These match internal/check/forensic, and the triage add-on searches for the
// keys.
const (
	auditRulesPath         = "/etc/audit/rules.d/90-hostveil-service-exec.rules"
	auditKey               = "hostveil-svc-exec"
	identityAuditRulesPath = "/etc/audit/rules.d/91-hostveil-identity.rules"
	identityAuditKey       = "hostveil-identity"
)

var identityAuditRules = []string{
	"-w /etc/passwd -p wa -k " + identityAuditKey,
	"-w /etc/shadow -p wa -k " + identityAuditKey,
	"-w /etc/sudoers -p wa -k " + identityAuditKey,
	"-w /etc/ssh/sshd_config -p wa -k " + identityAuditKey,
}

func buildIdentityAudit(f model.Finding) (Fix, error) {
	return Fix{
		FindingID: f.ID,
		Label:     "Record changes to account, sudo and SSH settings",
		Kind:      model.RemediationReview,
		Actions: []Action{{
			Label: "Write audit rules to " + identityAuditRulesPath + " and load them",
			Benefit: "The audit log shows which user and which program changed /etc/passwd, " +
				"/etc/shadow, /etc/sudoers or /etc/ssh/sshd_config.",
			Warning: "These files rarely change, so the audit log grows very little. To see the " +
				"records, run `ausearch -k " + identityAuditKey + " -i`. " + canRollBack,
			Kind:            ActionEdit,
			Path:            identityAuditRulesPath,
			CreateIfMissing: true,
			Transform: addAuditRules(
				"# Written by Hostveil: watch core account, sudo, and SSH configuration files.\n", identityAuditRules),
			AfterWrite:   augenrulesLoad,
			AfterRestore: augenrulesLoad,
		}},
	}, nil
}

// addAuditRules appends the rules the file does not have yet, starting a new
// file with header.
func addAuditRules(header string, rules []string) func([]byte) ([]byte, error) {
	return func(in []byte) ([]byte, error) {
		out := string(in)
		if out == "" {
			out = header
		}
		if !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		for _, r := range rules {
			if !strings.Contains(out, r) {
				out += r + "\n"
			}
		}
		return []byte(out), nil
	}
}

var augenrulesLoad = [][]string{{"augenrules", "--load"}}

func buildServiceExecAudit(f model.Finding) (Fix, error) {
	uid := f.Metadata["service_uid"]
	if _, err := strconv.Atoi(uid); err != nil {
		return Fix{}, fmt.Errorf("finding %s carries no numeric uid", f.ID)
	}
	rules := []string{
		"-a always,exit -F arch=b64 -S execve -F euid=" + uid + " -k " + auditKey,
		"-a always,exit -F arch=b32 -S execve -F euid=" + uid + " -k " + auditKey,
	}
	return Fix{
		FindingID: f.ID,
		Label:     "Record programs started by " + f.Service,
		Kind:      model.RemediationReview,
		Actions: []Action{{
			Label: "Write an audit rule for uid " + uid + " to " + auditRulesPath + " and load it",
			Benefit: "Every program the web server's account starts is recorded with its time and " +
				"arguments. If an attacker breaks in through a web application, that includes the " +
				"commands they run.",
			Warning: "A web application that starts programs itself, such as an image converter, " +
				"a PDF generator or a wiki that uses git, adds a record each time. After you apply " +
				"this, run `ausearch -k " + auditKey + "` for a day to see how many there are. " +
				canRollBack,
			Kind:            ActionEdit,
			Path:            auditRulesPath,
			CreateIfMissing: true,
			Transform: addAuditRules(
				"# Written by Hostveil: record programs started by web-server accounts.\n", rules),
			AfterWrite:   augenrulesLoad,
			AfterRestore: augenrulesLoad,
		}},
	}, nil
}

var lrPeriodDays = map[string]int{"daily": 1, "weekly": 7, "monthly": 30, "yearly": 365}

const lrTargetDays = 90

func lrRotateFor(period string) int {
	d := lrPeriodDays[period]
	return (lrTargetDays+d-1)/d - 1
}

var lrRotate = regexp.MustCompile(`^(\s*)rotate\s+(\d+)\s*$`)

// raiseLogrotate mirrors the checker's reading of the file (blocks, the rotate
// count, the period, size-only rotation) and only ever raises a rotate count.
func raiseLogrotate(defPeriod string, defRotate int) func([]byte) ([]byte, error) {
	return func(in []byte) ([]byte, error) {
		lines := strings.Split(string(in), "\n")
		var (
			inBlock, script, sized bool
			period                 string
			rotIdx, open           int
			changed                bool
		)
		var inserts []struct {
			at   int
			line string
		}
		for i, l := range lines {
			t := strings.TrimSpace(l)
			if script {
				if t == "endscript" {
					script = false
				}
				continue
			}
			if !inBlock {
				if strings.Contains(t, "{") && !strings.HasPrefix(t, "#") {
					inBlock, sized, period, rotIdx, open = true, false, "", -1, i
				}
				continue
			}
			f := strings.Fields(t)
			if len(f) == 0 || strings.HasPrefix(t, "#") {
				continue
			}
			switch {
			case t == "}":
				inBlock = false
				per := period
				if per == "" {
					if sized {
						continue
					}
					per = defPeriod
				}
				if _, ok := lrPeriodDays[per]; !ok {
					continue
				}
				want := lrRotateFor(per)
				if rotIdx >= 0 {
					m := lrRotate.FindStringSubmatch(lines[rotIdx])
					if n, _ := strconv.Atoi(m[2]); n < want {
						lines[rotIdx] = m[1] + "rotate " + strconv.Itoa(want)
						changed = true
					}
				} else if defRotate < want {
					inserts = append(inserts, struct {
						at   int
						line string
					}{open + 1, "\trotate " + strconv.Itoa(want)})
					changed = true
				}
			case f[0] == "postrotate" || f[0] == "prerotate" || f[0] == "firstaction" || f[0] == "lastaction" || f[0] == "preremove":
				script = true
			case lrRotate.MatchString(l):
				rotIdx = i
			case f[0] == "size":
				sized = true
			default:
				if _, ok := lrPeriodDays[f[0]]; ok && len(f) == 1 {
					period = f[0]
				}
			}
		}
		if !changed {
			return in, nil
		}
		for k := len(inserts) - 1; k >= 0; k-- {
			at := inserts[k].at
			lines = append(lines[:at], append([]string{inserts[k].line}, lines[at:]...)...)
		}
		return []byte(strings.Join(lines, "\n")), nil
	}
}

func buildLogrotateLonger(f model.Finding) (Fix, error) {
	p := f.Metadata["logrotate_file"]
	if p == "" {
		return Fix{}, fmt.Errorf("finding %s names no logrotate file", f.ID)
	}
	per := f.Metadata["default_period"]
	if per == "" {
		per = "weekly"
	}
	defRot := 0
	if raw := f.Metadata["default_rotate"]; raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			defRot = n
		}
	}
	return Fix{
		FindingID: f.ID,
		Label:     "Keep the logs in " + p + " for 90 days",
		Kind:      model.RemediationReview,
		Actions: []Action{{
			Label: "Raise the rotate count in " + p + " to cover 90 days",
			Benefit: "The logs this file manages go back 90 days, which helps when a break-in is " +
				"noticed late.",
			Warning: "Three months of logs from a busy web server can take several gigabytes. " +
				"This file comes from a package, so a later upgrade may ask whether to keep your " +
				"version. " + canRollBack,
			Kind:      ActionEdit,
			Path:      p,
			Transform: raiseLogrotate(per, defRot),
		}},
	}, nil
}
