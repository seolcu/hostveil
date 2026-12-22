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
		return false, "no recognized package manager; cannot verify automatic updates"
	default:
		return false, "automatic-update checks cover apt and dnf hosts only; detected " + string(env.PackageManager)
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
			"Install and enable unattended-upgrades: `apt install unattended-upgrades` then `dpkg-reconfigure -plow unattended-upgrades`.")
		if platform.Has(env.Runner, "unattended-upgrade") {
			f.Evidence["installed"] = "true"
			f.Evidence["config"] = c.AptConfigPath
			// A fix that writes any file other than the last one apt reads would
			// have no effect.
			if origin := aptOrigin(c.AptConfDir()); origin != "" {
				f.Evidence["set-by"] = origin
				f.Evidence["config"] = origin
			}
			f.HowToFix = "unattended-upgrades is installed but switched off. Set both periodic keys in " +
				f.Evidence["config"] + ": `APT::Periodic::Update-Package-Lists \"1\";` and " +
				"`APT::Periodic::Unattended-Upgrade \"1\";`."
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
		{"updates.process-accounting", "Process accounting is not installed", "Process accounting records commands after they exit, preserving an audit trail that ordinary process listings cannot reconstruct.", "lastcomm", "acct", model.SeverityLow},
		{"updates.sysstat", "System activity accounting is not installed", "sysstat keeps historical CPU, memory, disk, and network activity that helps distinguish compromise from ordinary load after an incident.", "sar", "sysstat", model.SeverityLow},
		{"updates.auditd", "The Linux audit daemon is not installed", "auditd records security-relevant kernel events under an explicit policy and preserves evidence that application logs do not contain.", "auditctl", "auditd", model.SeverityMedium},
		{"updates.debsums", "Installed package files cannot be verified", "debsums compares installed files with package checksums, exposing modified system binaries and damaged installations.", "debsums", "debsums", model.SeverityLow},
		{"updates.rkhunter", "No rootkit scanner is installed", "A second-opinion rootkit scanner checks the host for known persistence artifacts and suspicious system-file changes.", "rkhunter", "rkhunter", model.SeverityLow},
		{"updates.apt-show-versions", "Patch inventory tooling is not installed", "apt-show-versions makes installed and available package versions independently visible to patch-management audits.", "apt-show-versions", "apt-show-versions", model.SeverityLow},
		{"updates.apt-listchanges", "APT changelog review is not installed", "apt-listchanges surfaces important package changes before upgrades are committed.", "apt-listchanges", "apt-listchanges", model.SeverityLow},
		{"updates.fail2ban", "Repeated authentication failures are not automatically blocked", "fail2ban can temporarily block sources that repeatedly fail authentication, reducing online guessing attempts.", "fail2ban-client", "fail2ban", model.SeverityMedium},
	}
	if c.SysstatConfigPath != "" && platform.Has(env.Runner, "sar") {
		if data, err := os.ReadFile(c.SysstatConfigPath); err == nil && !sysstatEnabled(data) {
			findings = append(findings, model.NewFinding("updates.sysstat-disabled", "System activity collection is disabled", model.SeverityLow, model.SourceUpdates, model.RemediationAuto,
				model.WithDescription("sysstat is installed, but its periodic collector is disabled, so no historical activity exists when an incident needs investigation."),
				model.WithHowToFix("Set ENABLED=\"true\" in "+c.SysstatConfigPath+"."), model.WithEvidence("config", c.SysstatConfigPath)))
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
		findings = append(findings, packageFinding("updates.pam-pwquality", "PAM has no password-quality module", "pam_pwquality rejects weak new passwords before they become reusable credentials on this host.", "libpam-pwquality", model.SeverityMedium))
	}
	if len(c.PAMTmpdirPaths) > 0 && !pamModulePresent(c.PAMTmpdirPaths) {
		findings = append(findings, packageFinding("updates.pam-tmpdir", "PAM sessions share global temporary directories", "pam_tmpdir gives each authenticated user private temporary directories instead of sharing predictable names in /tmp.", "libpam-tmpdir", model.SeverityLow))
	}

	// `apt-get --just-print upgrade` has a stable output format, but it leaves out
	// upgrades held back for needing new or removed packages, and security updates
	// are often among them. apt's warning about its own format goes to stderr,
	// which Run does not capture.
	questions := 2
	out, err := env.Runner.Run(ctx, "apt", "list", "--upgradable")
	if err != nil {
		reasons = append(reasons, "cannot list pending updates")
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
		model.WithHowToFix("Install the `"+pkg+"` package after reviewing its services and disk use."),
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
		reasons = append(reasons, "cannot tell whether dnf-automatic is enabled; systemctl is not available")
	case err != nil:
		configFailed = true
		reasons = append(reasons, "cannot tell whether dnf-automatic is enabled; systemctl did not answer")
	case props["LoadState"] != "loaded":
		// systemd answered and does not have the unit.
		f := disabledFinding("dnf-automatic",
			"Install and enable dnf-automatic: `dnf install dnf-automatic`, set `apply_updates = yes` under [commands] in "+
				c.DnfAutomaticConfig+", then `systemctl enable --now dnf-automatic.timer`.")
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
			reasons = append(reasons, "cannot tell whether dnf-automatic installs updates; "+c.DnfAutomaticConfig+" could not be read")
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
			reasons = append(reasons, "cannot tell whether a reboot is pending; neither needs-restarting nor `dnf needs-restarting` answered (`dnf install dnf-utils`)")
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
			reason += "; checked that automatic updates are configured, but not whether they have caught up"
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
		return "dnf-automatic runs but only downloads updates; its default is `apply_updates = no`. " +
			"Set `apply_updates = yes` under [commands] in " + config + "."
	case !apply:
		return "Set `apply_updates = yes` under [commands] in " + config +
			", then `systemctl enable --now dnf-automatic.timer`; the default only downloads updates."
	default:
		return "Enable it: `systemctl enable --now dnf-automatic.timer`."
	}
}

func rebootFinding() model.Finding {
	return model.NewFinding("updates.reboot-required", "A reboot is needed for installed security updates to take effect",
		model.SeverityHigh, model.SourceUpdates, model.RemediationReview,
		model.WithDescription("Updates to the kernel or a core library have been installed, but the running system is still using the old code held in memory. Until this host restarts, it stays vulnerable to exactly the issues those patches fixed, and because the packages already show as up to date, it is easy to believe the work is finished."),
		model.WithHowToFix("Restart the host when you can take the downtime: `sudo reboot`. Check what will restart with it first if you run services without a restart policy."),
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
	return model.NewFinding("updates.pending-security", fmt.Sprintf("%d security update(s) are available but not installed", n),
		sev, model.SourceUpdates, model.RemediationReview,
		model.WithDescription("These packages have published security fixes that this host has not applied. Every one is a publicly documented vulnerability with a patch already written, which is the category attackers scan for first. A large backlog usually means automatic updates are configured and failing."),
		model.WithHowToFix("Apply them: `"+howToFix+"`. If automatic updates are enabled and this backlog keeps growing, check `systemctl status unattended-upgrades` or the dnf-automatic timer for errors."),
		model.WithEvidence("pending", strconv.Itoa(n)), model.WithEvidence("package-manager", mechanism),
	)
}

func disabledFinding(mechanism, howToFix string) model.Finding {
	return model.NewFinding("updates.disabled", "Automatic security updates are not enabled",
		model.SeverityMedium, model.SourceUpdates, model.RemediationReview,
		model.WithDescription("Without automatic security updates, known vulnerabilities in your OS and its packages stay unpatched until you manually update. Most self-hosters forget, leaving public services exploitable for months."),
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
