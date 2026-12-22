// Package updates checks that apt and dnf hosts install security updates
// automatically, and that none are waiting for an install or a reboot.
package updates

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// Checker reports whether automatic security updates are enabled.
type Checker struct {
	// AptConfigPath is the conventional apt periodic-upgrade config.
	AptConfigPath string
	// AptConfDirPath is the directory apt reads fragments from; empty means
	// aptConfDir.
	AptConfDirPath string
	// RebootRequiredPath is the flag file apt's packages create when an installed
	// update needs a reboot.
	RebootRequiredPath string
	// PAMModulePaths and PAMTmpdirPaths are the locations and globs checked for
	// pam_pwquality and pam_tmpdir. Empty skips the check.
	PAMModulePaths []string
	PAMTmpdirPaths []string
	// SysstatConfigPath switches sysstat's collection on or off.
	SysstatConfigPath string
	// dnf5 reads DnfAutomaticDefaults and then DnfAutomaticConfig over it. dnf4
	// has only the second.
	DnfAutomaticDefaults string
	DnfAutomaticConfig   string
	// OSReleasePath supplies VERSION_CODENAME; empty means /etc/os-release.
	OSReleasePath string
}

func (c *Checker) osReleasePath() string {
	if c.OSReleasePath != "" {
		return c.OSReleasePath
	}
	return "/etc/os-release"
}

// New returns an updates checker.
func New() *Checker {
	return &Checker{
		AptConfigPath:      "/etc/apt/apt.conf.d/20auto-upgrades",
		RebootRequiredPath: "/var/run/reboot-required",
		PAMModulePaths: []string{
			"/usr/lib/*/security/pam_pwquality.so",
			"/lib/*/security/pam_pwquality.so",
			"/usr/lib/security/pam_pwquality.so",
			"/lib/security/pam_pwquality.so",
		},
		PAMTmpdirPaths: []string{
			"/usr/lib/*/security/pam_tmpdir.so",
			"/lib/*/security/pam_tmpdir.so",
			"/usr/lib/security/pam_tmpdir.so",
			"/lib/security/pam_tmpdir.so",
		},
		SysstatConfigPath:    "/etc/default/sysstat",
		DnfAutomaticDefaults: "/usr/share/dnf5/dnf5-plugins/automatic.conf",
		DnfAutomaticConfig:   "/etc/dnf/automatic.conf",
	}
}

// Source identifies the updates domain.
func (*Checker) Source() model.Source { return model.SourceUpdates }

// Available requires a package manager whose auto-update mechanism this checker can
// verify. apk and pacman have no standard one, and running anyway would score the
// axis as clean.
func (*Checker) Available(_ context.Context, env platform.Env) (bool, string) {
	switch env.PackageManager {
	case platform.PMApt, platform.PMDnf:
		return true, ""
	case platform.PMUnknown:
		return false, "found no package manager that Hostveil knows; automatic updates were not " +
			"checked"
	default:
		return false, "Hostveil checks automatic updates only on hosts with apt or dnf; this one has " + string(env.PackageManager)
	}
}

// Check reports whether automatic updates are enabled and whether they have caught
// up. An enabled mechanism does not mean the host runs patched code.
func (c *Checker) Check(ctx context.Context, env platform.Env) ([]model.Finding, error) {
	switch env.PackageManager {
	case platform.PMApt:
		return c.auditApt(ctx, env)
	case platform.PMDnf:
		return c.auditDnf(ctx, env)
	default:
		return nil, fmt.Errorf("unsupported package manager %q: Available should have skipped this checker", env.PackageManager)
	}
}

func (c *Checker) auditApt(ctx context.Context, env platform.Env) ([]model.Finding, error) {
	var findings []model.Finding
	var reasons []string
	enabled, ok := c.aptEnabled(ctx, env)
	switch {
	case !ok:
		reasons = append(reasons, "cannot tell whether unattended upgrades are enabled: neither `apt-config dump "+
			periodicKey+"` nor "+c.AptConfigPath+" could be read")
	case !enabled:
		// With the package installed, the fix writes one config file and is Auto.
		// Without it, the fix has to install a package, which no checkpoint
		// reverses.
		f := disabledFinding("unattended-upgrades",
			"Run `apt install unattended-upgrades`, then `dpkg-reconfigure -plow "+
				"unattended-upgrades`.")
		if platform.Has(env.Runner, "unattended-upgrade") {
			f.Evidence["installed"] = "true"
			f.Evidence["config"] = c.AptConfigPath
			// A fix that writes any file other than the last one apt reads would
			// have no effect.
			if origin := aptOrigin(c.AptConfDir()); origin != "" {
				f.Evidence["set-by"] = origin
				f.Evidence["config"] = origin
			}
			f.HowToFix = "unattended-upgrades is installed but turned off. Set both of these in " + f.Evidence["config"] + ": " +
				"`APT::Periodic::Update-Package-Lists \"1\";` and `APT::Periodic::Unattended-Upgrade " +
				"\"1\";`."
			f.Remediation = model.RemediationAuto
		}
		findings = append(findings, f)
	}
	// apt's packages create this file when an update needs a restart to take
	// effect.
	if _, err := os.Stat(c.RebootRequiredPath); err == nil {
		findings = append(findings, rebootFinding())
	}

	// Installing a package changes the package database and may start a service,
	// so all of these are Review.
	tools := []struct {
		id, title, description, command, pkg string
		severity                             model.Severity
	}{
		{"updates.process-accounting", "No record of the commands that ran", "Process accounting " +
			"records each command after it ends, with its user and time. Without it, you cannot look " +
			"up later what ran on this host.", "lastcomm", "acct", model.SeverityLow},
		{"updates.sysstat", "No history of system activity", "sysstat records CPU, " +
			"memory, disk and network use. After an incident, the history helps you tell an attack " +
			"from normal load.", "sar", "sysstat", model.SeverityLow},
		{"updates.auditd", "The Linux audit service is not installed", "auditd records security " +
			"events in the kernel, such as changes to important files. Application logs do not " +
			"contain them.", "auditctl", "auditd", model.SeverityMedium},
		{"updates.debsums", "Installed files cannot be checked for changes", "debsums compares " +
			"installed files with their packages' checksums, so you notice a program that was " +
			"replaced or damaged.", "debsums", "debsums", model.SeverityLow},
		{"updates.rkhunter", "No rootkit scanner is installed", "A rootkit hides an attacker on the " +
			"system. A scanner looks for known rootkits and suspicious changes to system files.", "rkhunter", "rkhunter", model.SeverityLow},
		{"updates.apt-show-versions", "No tool lists which packages have an update", "apt-show-versions " +
			"lists the installed version of each package next to the newest available one.", "apt-show-versions", "apt-show-versions", model.SeverityLow},
		{"updates.apt-listchanges", "Package changes are not shown before an upgrade", "apt-listchanges shows " +
			"what changed in a package before an upgrade installs it.", "apt-listchanges", "apt-listchanges", model.SeverityLow},
		{"updates.fail2ban", "Repeated failed logins are not blocked", "fail2ban " +
			"blocks an IP address for a while after several failed logins, which slows down password " +
			"guessing.", "fail2ban-client", "fail2ban", model.SeverityMedium},
	}
	if c.SysstatConfigPath != "" && platform.Has(env.Runner, "sar") {
		if data, err := os.ReadFile(c.SysstatConfigPath); err == nil && !sysstatEnabled(data) {
			findings = append(findings, model.NewFinding("updates.sysstat-disabled", "System "+
				"activity is not recorded", model.SeverityLow, model.SourceUpdates, model.RemediationAuto,
				model.WithDescription("sysstat is installed, but its data collection is off. After "+
					"an incident, there is no history to look at."),
				model.WithHowToFix("Set `ENABLED=\"true\"` in "+c.SysstatConfigPath+"."), model.WithEvidence("config", c.SysstatConfigPath)))
		}
	}
	for _, tool := range tools {
		if platform.Has(env.Runner, tool.command) {
			continue
		}
		// CrowdSec blocks authentication failures too.
		if tool.id == "updates.fail2ban" && platform.Has(env.Runner, "cscli") {
			continue
		}
		findings = append(findings, packageFinding(tool.id, tool.title, tool.description, tool.pkg, tool.severity))
	}
	if len(c.PAMModulePaths) > 0 && !pamModulePresent(c.PAMModulePaths) {
		findings = append(findings, packageFinding("updates.pam-pwquality", "Weak passwords are not "+
			"refused", "Without "+
			"pam_pwquality, users can set short or common passwords on this host.", "libpam-pwquality", model.SeverityMedium))
	}
	if len(c.PAMTmpdirPaths) > 0 && !pamModulePresent(c.PAMTmpdirPaths) {
		findings = append(findings, packageFinding("updates.pam-tmpdir", "Login sessions share the "+
			"same temporary directory", "pam_tmpdir "+
			"gives each user a private temporary directory. In a shared /tmp, another user can guess "+
			"a file name and interfere with it.", "libpam-tmpdir", model.SeverityLow))
	}

	// `apt-get --just-print upgrade` has a stable output format, but it leaves out
	// upgrades held back for needing new or removed packages, and security updates
	// are often among them. apt's warning about its own format goes to stderr,
	// which Run does not capture.
	questions := 2
	out, err := env.Runner.Run(ctx, "apt", "list", "--upgradable")
	if err != nil {
		reasons = append(reasons, "cannot list pending updates; they were not checked")
	} else {
		if n := countAptSecurityUpdates(string(out)); n > 0 {
			findings = append(findings, pendingFinding(n, "apt", "sudo apt update && sudo apt dist-upgrade"))
		}
		// Asked only when updates are on and could be listed. See aptexcluded.go.
		if ok && enabled {
			questions++
			groups, gerr := excludedOrigins(ctx, env.Runner, string(out), env.DistroID, osReleaseCodename(c.osReleasePath()))
			switch {
			case gerr != nil:
				reasons = append(reasons, gerr.Error())
			case len(groups) > 0:
				findings = append(findings, excludedFinding(groups))
			}
		}
	}

	if len(reasons) > 0 {
		return findings, &check.PartialError{
			Reason:  strings.Join(reasons, "; "),
			Covered: questions - len(reasons),
			Total:   questions,
		}
	}
	return findings, nil
}

func packageFinding(id, title, description, pkg string, severity model.Severity) model.Finding {
	return model.NewFinding(id, title, severity, model.SourceUpdates, model.RemediationReview,
		model.WithDescription(description),
		model.WithHowToFix("Install the `"+pkg+"` package."),
		model.WithEvidence("package-manager", "apt"), model.WithEvidence("package", pkg))
}

// dnfTimeout bounds the dnf probes, which may download repository metadata.
const dnfTimeout = 5 * time.Minute

func (c *Checker) auditDnf(ctx context.Context, env platform.Env) ([]model.Finding, error) {
	var findings []model.Finding
	var reasons []string

	// LoadState separates a unit that is not installed, which is a finding, from a
	// systemctl that did not answer. UnitFileState is read because on dnf5
	// dnf-automatic.timer is an alias, and `systemctl is-enabled` prints "alias"
	// whether the timer is on or not; show resolves the alias.
	configFailed := false
	state, err := env.Runner.Run(ctx, "systemctl", "show", "dnf-automatic.timer", "--property=LoadState,UnitFileState")
	props := systemdProps(string(state))
	switch {
	case err != nil && !platform.Has(env.Runner, "systemctl"):
		configFailed = true
		reasons = append(reasons, "cannot tell whether dnf-automatic is on, because systemctl is not "+
			"available")
	case err != nil:
		configFailed = true
		reasons = append(reasons, "cannot tell whether dnf-automatic is on, because systemctl did "+
			"not answer")
	case props["LoadState"] != "loaded":
		// systemd answered and does not have the unit.
		f := disabledFinding("dnf-automatic",
			"Run `dnf install dnf-automatic`, set `apply_updates = yes` under [commands] in "+c.DnfAutomaticConfig+", "+
				"then run `systemctl enable --now dnf-automatic.timer`.")
		f.Evidence["installed"] = "false"
		f.Evidence["config"] = c.DnfAutomaticConfig
		findings = append(findings, f)
	default:
		// dnf-automatic ships with apply_updates = no, so a running timer may
		// only download updates.
		apply, ok := c.dnfApplyUpdates()
		timerOn := props["UnitFileState"] == "enabled"
		switch {
		case !ok:
			configFailed = true
			reasons = append(reasons, "cannot tell whether dnf-automatic installs updates, because "+c.DnfAutomaticConfig+" "+
				"could not be read")
		case !timerOn || !apply:
			f := disabledFinding("dnf-automatic", dnfAutomaticHowToFix(c.DnfAutomaticConfig, timerOn, apply))
			f.Evidence["installed"] = "true"
			f.Evidence["config"] = c.DnfAutomaticConfig
			f.Evidence["timer"] = map[bool]string{true: "enabled", false: "disabled"}[timerOn]
			f.Evidence["apply_updates"] = map[bool]string{true: "yes", false: "no"}[apply]
			if timerOn {
				// One key in one file, reversible from a checkpoint.
				f.Remediation = model.RemediationAuto
			}
			findings = append(findings, f)
		}
	}

	// dnf5 has no needs-restarting binary, only the dnf subcommand. Both dnf probes
	// may refresh expired repository metadata, which can take longer than
	// platform.DefaultTimeout.
	dnfCtx, cancel := context.WithTimeout(ctx, dnfTimeout)
	defer cancel()
	var rebootOut []byte
	if platform.Has(env.Runner, "needs-restarting") {
		rebootOut, _ = env.Runner.Run(dnfCtx, "needs-restarting", "-r")
	} else {
		rebootOut, _ = env.Runner.Run(dnfCtx, "dnf", "needs-restarting", "-r")
	}
	switch classifyNeedsRestarting(string(rebootOut)) {
	case rebootRequired:
		findings = append(findings, rebootFinding())
	case rebootUnknown:
		if platform.Has(env.Runner, "needs-restarting") {
			reasons = append(reasons, "cannot tell whether a reboot is pending")
		} else {
			reasons = append(reasons, "cannot tell whether a reboot is pending, because neither "+
				"needs-restarting nor `dnf needs-restarting` answered (`dnf install dnf-utils`)")
		}
	}

	// dnf5 reads a bare `security` as an advisory name, exits 0 and lists nothing,
	// so the option needs its dashes.
	secOut, err := env.Runner.Run(dnfCtx, "dnf", "-q", "updateinfo", "list", "--security")
	switch {
	case err != nil:
		reasons = append(reasons, "cannot list pending security updates")
	default:
		if n := countDnfSecurityAdvisories(string(secOut)); n > 0 {
			findings = append(findings, pendingFinding(n, "dnf", "sudo dnf upgrade --security"))
		}
	}

	if len(reasons) == 3 {
		return nil, errors.New(strings.Join(reasons, "; "))
	}
	if len(reasons) > 0 {
		reason := strings.Join(reasons, "; ")
		if !configFailed {
			reason += "; automatic updates were checked, but not whether updates are waiting"
		}
		return findings, &check.PartialError{
			Reason:  reason,
			Covered: 3 - len(reasons),
			Total:   3,
		}
	}
	return findings, nil
}

// aptUnattendedEnabled reports whether the apt periodic config enables unattended
// upgrades. An absent file is a real "no"; ok is false when the file exists and
// cannot be read. An empty value is on: apt.systemd.daily skips the run only for 0.
func aptUnattendedEnabled(path string) (enabled, ok bool) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: fixed system path
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, true
	case err != nil:
		return false, false
	}
	val, set := aptPeriodicUnattendedValue(data)
	return set && val != "0", true
}

func sysstatEnabled(data []byte) bool {
	enabled := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != "ENABLED" {
			continue
		}
		v = strings.TrimSpace(v)
		switch {
		case strings.HasPrefix(v, `"`):
			if end := strings.IndexByte(v[1:], '"'); end >= 0 {
				v = v[1 : 1+end]
			}
		case strings.HasPrefix(v, `'`):
			if end := strings.IndexByte(v[1:], '\''); end >= 0 {
				v = v[1 : 1+end]
			}
		default:
			if idx := strings.IndexAny(v, " \t#"); idx >= 0 {
				v = v[:idx]
			}
		}
		enabled = v == "true"
	}
	return enabled
}

func pamModulePresent(paths []string) bool {
	for _, p := range paths {
		if strings.ContainsAny(p, "*?[") {
			if matches, err := filepath.Glob(p); err == nil && len(matches) > 0 {
				return true
			}
			continue
		}
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

type rebootState int

const (
	rebootNotNeeded rebootState = iota
	rebootRequired
	rebootUnknown
)

// classifyNeedsRestarting reads the answer from the text, because the command exits
// non-zero when a reboot is needed. Unrecognized text is no answer.
func classifyNeedsRestarting(out string) rebootState {
	lower := strings.ToLower(out)
	switch {
	case strings.Contains(lower, "reboot is required"),
		strings.Contains(lower, "reboot is probably required"):
		return rebootRequired
	case strings.Contains(lower, "reboot should not be necessary"):
		return rebootNotNeeded
	default:
		return rebootUnknown
	}
}

// countAptSecurityUpdates counts upgradable packages coming from a security suite,
// which apt names after the slash:
//
//	libssl3/jammy-security 3.0.2-0ubuntu1.18 amd64 [upgradable from: ...]
func countAptSecurityUpdates(out string) int {
	n := 0
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		name, rest, ok := strings.Cut(line, "/")
		if !ok || name == "" || !strings.Contains(rest, "upgradable from:") {
			continue
		}
		suite, _, _ := strings.Cut(rest, " ")
		if strings.Contains(suite, "-security") {
			n++
		}
	}
	return n
}

// countDnfSecurityAdvisories counts rows in `dnf updateinfo list --security`, one
// per package. dnf4 prints "ADVISORY SEVERITY/Sec. package"; dnf5 prints a header
// and then "ADVISORY security SEVERITY package ISSUED".
func countDnfSecurityAdvisories(out string) int {
	n := 0
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if fields[1] == "security" || strings.HasSuffix(fields[1], "/Sec.") {
			n++
		}
	}
	return n
}

// systemdProps reads `systemctl show --property=...` output, which systemd prints in
// its own order.
func systemdProps(out string) map[string]string {
	props := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			props[k] = v
		}
	}
	return props
}

// dnfApplyUpdates reports whether dnf-automatic will install what it downloads.
// Absent everywhere means no, the shipped default. ok is false when a file exists and
// cannot be read.
func (c *Checker) dnfApplyUpdates() (apply, ok bool) {
	for _, p := range []string{c.DnfAutomaticDefaults, c.DnfAutomaticConfig} {
		data, err := os.ReadFile(p) //nolint:gosec // G304: fixed system path, overridable only by tests
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, false
		}
		if v, set := iniValue(string(data), "commands", "apply_updates"); set {
			apply = parseDnfBool(v)
		}
	}
	return apply, true
}

// iniValue returns the last value of key in section, as libdnf's parser does.
func iniValue(text, section, key string) (value string, set bool) {
	current := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			current = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if current != section {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == key {
			value, set = strings.TrimSpace(v), true
		}
	}
	return value, set
}

func parseDnfBool(v string) bool {
	switch strings.ToLower(v) {
	case "1", "yes", "true", "on":
		return true
	}
	return false
}

func dnfAutomaticHowToFix(config string, timerOn, apply bool) string {
	switch {
	case !apply && timerOn:
		return "dnf-automatic downloads updates but does not install them. Set `apply_updates = yes` " +
			"under [commands] in " + config + "."
	case !apply:
		return "Set `apply_updates = yes` under [commands] in " + config + ", because dnf-automatic " +
			"only downloads updates by default. Then run `systemctl enable --now " +
			"dnf-automatic.timer`."
	default:
		return "Run `systemctl enable --now dnf-automatic.timer`."
	}
}

func rebootFinding() model.Finding {
	return model.NewFinding("updates.reboot-required", "Installed security updates need a reboot",
		model.SeverityHigh, model.SourceUpdates, model.RemediationReview,
		model.WithDescription("An update to the kernel or a core library is installed, but the "+
			"running system still uses the old version. The vulnerabilities it fixes stay open until "+
			"this host restarts."),
		model.WithHowToFix("Run `sudo reboot` when your services can be down for a few minutes. "+
			"Check first which services do not start again on their own."),
		model.WithEvidence("mechanism", "reboot flag"),
	)
}

// pendingFinding reports security updates that are available and not applied. Ten or
// more suggest that automatic updates are failing.
func pendingFinding(n int, mechanism, howToFix string) model.Finding {
	sev := model.SeverityMedium
	if n >= 10 {
		sev = model.SeverityHigh
	}
	return model.NewFinding("updates.pending-security", fmt.Sprintf("%d security update(s) are "+
		"waiting to be installed", n),
		sev, model.SourceUpdates, model.RemediationReview,
		model.WithDescription("These packages have a security fix that is not installed here yet. "+
			"The vulnerabilities are public, so attackers know about them."),
		model.WithHowToFix("Run `"+howToFix+"`. If automatic updates are on and updates still "+
			"pile up, check `systemctl status unattended-upgrades` or the dnf-automatic timer for "+
			"errors."),
		model.WithEvidence("pending", strconv.Itoa(n)), model.WithEvidence("package-manager", mechanism),
	)
}

func disabledFinding(mechanism, howToFix string) model.Finding {
	return model.NewFinding("updates.disabled", "Automatic security updates are off",
		model.SeverityMedium, model.SourceUpdates, model.RemediationReview,
		model.WithDescription("Known vulnerabilities in the operating system and its packages stay "+
			"open until you install updates yourself."),
		model.WithHowToFix(howToFix),
		model.WithEvidence("mechanism", mechanism),
	)
}

// AptConfDir is the directory apt reads its fragments from.
func (c *Checker) AptConfDir() string {
	if c.AptConfDirPath != "" {
		return c.AptConfDirPath
	}
	return aptConfDir
}

// aptEnabled reports whether unattended upgrades are in force, and whether that could
// be answered. The conventional file is read only when apt cannot be asked.
func (c *Checker) aptEnabled(ctx context.Context, env platform.Env) (enabled, ok bool) {
	if value, set, asked := aptEffective(ctx, env.Runner); asked {
		return set && value != "0", true
	}
	return aptUnattendedEnabled(c.AptConfigPath)
}
