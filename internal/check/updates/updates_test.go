package updates

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/check/checktest"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// aptChecker builds a checker over a temp dir. enabled controls whether
// unattended-upgrades is configured, reboot whether the reboot flag file exists.
func aptChecker(t *testing.T, enabled, reboot bool) *Checker {
	t.Helper()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "20auto-upgrades")
	if enabled {
		content := "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"
		if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	flag := filepath.Join(dir, "reboot-required")
	if reboot {
		if err := os.WriteFile(flag, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	osRelease := filepath.Join(dir, "os-release")
	if err := os.WriteFile(osRelease, []byte("ID=ubuntu\nVERSION_CODENAME=jammy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &Checker{AptConfigPath: cfg, RebootRequiredPath: flag, OSReleasePath: osRelease}
}

func aptEnv(upgradable string) platform.Env {
	return platform.Env{
		PackageManager: platform.PMApt,
		Runner:         checktest.New().Outputs(map[string]string{"apt list --upgradable": upgradable}),
	}
}

const noUpgrades = "Listing...\n"

func ids(fs []model.Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.ID
	}
	return out
}

func find(t *testing.T, fs []model.Finding, id string) model.Finding {
	t.Helper()
	for _, f := range fs {
		if f.ID == id {
			return f
		}
	}
	t.Fatalf("no %s in %v", id, ids(fs))
	return model.Finding{}
}

func TestAptDisabled(t *testing.T) {
	fs, err := aptChecker(t, false, false).Check(context.Background(), aptEnv(noUpgrades))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID != "updates.disabled" {
		t.Errorf("expected one updates.disabled finding, got %v", ids(fs))
	}
}

func TestAptEnabled(t *testing.T) {
	fs, err := aptChecker(t, true, false).Check(context.Background(), aptEnv(noUpgrades))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("a fully patched host with unattended-upgrades on is clean, got %v", ids(fs))
	}
}

func TestEnabledButRebootPendingIsNotClean(t *testing.T) {
	fs, err := aptChecker(t, true, true).Check(context.Background(), aptEnv(noUpgrades))
	if err != nil {
		t.Fatal(err)
	}
	f := find(t, fs, "updates.reboot-required")
	if f.Severity != model.SeverityHigh {
		t.Errorf("severity = %v, want high", f.Severity)
	}
	if len(fs) != 1 {
		t.Errorf("want only the reboot finding, got %v", ids(fs))
	}
}

func TestEnabledButSecurityUpdatesPendingIsNotClean(t *testing.T) {
	upgradable := `Listing...
libssl3/jammy-security 3.0.2-0ubuntu1.18 amd64 [upgradable from: 3.0.2-0ubuntu1.15]
linux-libc-dev/jammy-security 5.15.0-91.101 amd64 [upgradable from: 5.15.0-88.98]
vim/jammy-updates 2:8.2.3995-1ubuntu2.15 amd64 [upgradable from: 2:8.2.3995-1ubuntu2.13]
`
	fs, err := aptChecker(t, true, false).Check(context.Background(),
		ubuntuOrigins(upgradable, "libssl3", "linux-libc-dev", "vim"))
	if err != nil {
		t.Fatal(err)
	}
	f := find(t, fs, "updates.pending-security")
	// vim comes from -updates.
	if f.Evidence["pending"] != "2" {
		t.Errorf("pending = %q, want 2 (only the -security rows)", f.Evidence["pending"])
	}
	if f.Severity != model.SeverityMedium {
		t.Errorf("severity = %v, want medium for a small backlog", f.Severity)
	}
}

func TestLargeSecurityBacklogIsHigh(t *testing.T) {
	var b strings.Builder
	b.WriteString("Listing...\n")
	var names []string
	for i := 0; i < 12; i++ {
		names = append(names, "pkg"+strings.Repeat("x", i))
		b.WriteString(names[i] + "/jammy-security 1.2 amd64 [upgradable from: 1.1]\n")
	}
	fs, err := aptChecker(t, true, false).Check(context.Background(), ubuntuOrigins(b.String(), names...))
	if err != nil {
		t.Fatal(err)
	}
	if f := find(t, fs, "updates.pending-security"); f.Severity != model.SeverityHigh {
		t.Errorf("severity = %v, want high for a 12-package backlog", f.Severity)
	}
}

func TestAptUnreadableUpgradeListIsPartial(t *testing.T) {
	env := platform.Env{PackageManager: platform.PMApt, Runner: checktest.New()}
	fs, err := aptChecker(t, false, false).Check(context.Background(), env)

	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("want a PartialError so the axis reports Degraded, got %v", err)
	}
	find(t, fs, "updates.disabled")
}

func dnfEnv(outputs map[string]string) platform.Env {
	return platform.Env{PackageManager: platform.PMDnf, Runner: checktest.New().Outputs(outputs)}
}

func dnfClean() map[string]string {
	return map[string]string{
		"systemctl show dnf-automatic.timer --property=LoadState,UnitFileState": "LoadState=loaded\nUnitFileState=enabled\n",
		"needs-restarting -r":               "No core libraries or services have been updated since boot-up.\nReboot should not be necessary.\n",
		"dnf -q updateinfo list --security": "",
	}
}

// dnfChecker reads dnf-automatic's config from a temp directory with no shipped
// defaults. An empty conf means no override file.
func dnfChecker(t *testing.T, conf string) *Checker {
	t.Helper()
	dir := t.TempDir()
	c := New()
	c.DnfAutomaticDefaults = filepath.Join(dir, "defaults.conf")
	c.DnfAutomaticConfig = filepath.Join(dir, "automatic.conf")
	if conf != "" {
		if err := os.WriteFile(c.DnfAutomaticConfig, []byte(conf), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

const dnfApplies = "[commands]\napply_updates = yes\n"

func TestDnfEnabled(t *testing.T) {
	fs, err := dnfChecker(t, dnfApplies).Check(context.Background(), dnfEnv(dnfClean()))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("enabled dnf-automatic on a patched host is clean, got %v", ids(fs))
	}
}

func TestDnfDisabled(t *testing.T) {
	out := dnfClean()
	out["systemctl show dnf-automatic.timer --property=LoadState,UnitFileState"] = "LoadState=loaded\nUnitFileState=disabled\n"
	fs, err := dnfChecker(t, dnfApplies).Check(context.Background(), dnfEnv(out))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID != "updates.disabled" {
		t.Errorf("expected one updates.disabled finding, got %v", ids(fs))
	}
}

// `needs-restarting -r` exits non-zero when a reboot is required.
func TestDnfRebootRequiredReadFromText(t *testing.T) {
	out := dnfClean()
	out["needs-restarting -r"] = "Core libraries or services have been updated since boot-up:\n  * kernel\n\nReboot is required to fully utilize these updates.\n"
	fs, err := dnfChecker(t, dnfApplies).Check(context.Background(), dnfEnv(out))
	if err != nil {
		t.Fatal(err)
	}
	find(t, fs, "updates.reboot-required")
}

func TestDnfSecurityAdvisoriesCounted(t *testing.T) {
	out := dnfClean()
	out["dnf -q updateinfo list --security"] = `FEDORA-2026-aaaa Important/Sec. openssl-3.2.1-1.fc41.x86_64
FEDORA-2026-bbbb Moderate/Sec.  curl-8.6.0-1.fc41.x86_64
`
	fs, err := dnfChecker(t, dnfApplies).Check(context.Background(), dnfEnv(out))
	if err != nil {
		t.Fatal(err)
	}
	if f := find(t, fs, "updates.pending-security"); f.Evidence["pending"] != "2" {
		t.Errorf("pending = %q, want 2", f.Evidence["pending"])
	}
}

func TestDnfUnrecognizedRebootAnswerIsPartial(t *testing.T) {
	out := dnfClean()
	out["needs-restarting -r"] = "some future wording nobody anticipated\n"
	_, err := dnfChecker(t, dnfApplies).Check(context.Background(), dnfEnv(out))

	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("want a PartialError, got %v", err)
	}
}

func TestClassifyNeedsRestarting(t *testing.T) {
	for _, tc := range []struct {
		out  string
		want rebootState
	}{
		{"Reboot should not be necessary.", rebootNotNeeded},
		{"Reboot is required to fully utilize these updates.", rebootRequired},
		{"Reboot is probably required to fully utilize these updates.", rebootRequired},
		{"", rebootUnknown},
		{"command not found", rebootUnknown},
	} {
		if got := classifyNeedsRestarting(tc.out); got != tc.want {
			t.Errorf("classifyNeedsRestarting(%q) = %v, want %v", tc.out, got, tc.want)
		}
	}
}

// On any other package manager the checker must skip, so that the axis is N/A and
// never scored as clean.
func TestAvailableByPackageManager(t *testing.T) {
	for _, tc := range []struct {
		pm      platform.PackageManager
		wantOK  bool
		wantSub string
	}{
		{platform.PMApt, true, ""},
		{platform.PMDnf, true, ""},
		{platform.PMApk, false, "apk"},
		{platform.PMPacman, false, "pacman"},
		{platform.PMUnknown, false, "no recognized package manager"},
	} {
		ok, reason := New().Available(context.Background(), platform.Env{PackageManager: tc.pm})
		if ok != tc.wantOK {
			t.Errorf("%q: Available = %v, want %v", tc.pm, ok, tc.wantOK)
		}
		if ok && reason != "" {
			t.Errorf("%q: available checker gave a skip reason %q", tc.pm, reason)
		}
		if !ok && !strings.Contains(reason, tc.wantSub) {
			t.Errorf("%q: reason %q does not mention %q", tc.pm, reason, tc.wantSub)
		}
	}
}

// Nil findings would score 100, so Check must error if Available stops filtering.
func TestCheckRejectsUnsupportedPackageManager(t *testing.T) {
	for _, pm := range []platform.PackageManager{platform.PMApk, platform.PMPacman, platform.PMUnknown} {
		fs, err := New().Check(context.Background(), platform.Env{PackageManager: pm})
		if err == nil {
			t.Errorf("%q: Check returned nil error; a silent clean result", pm)
		}
		if len(fs) != 0 {
			t.Errorf("%q: Check returned findings %v alongside the error", pm, fs)
		}
	}
}

// needs-restarting ships in dnf-utils, which a minimal Fedora or Rocky lacks. The
// unanswered reboot question must not stop the security updates being counted.
func TestMissingNeedsRestartingStillCountsSecurityUpdates(t *testing.T) {
	out := dnfClean()
	out["dnf -q updateinfo list --security"] = `FEDORA-2026-aaaa Important/Sec. openssl-3.2.1-1.fc41.x86_64
FEDORA-2026-bbbb Moderate/Sec.  curl-8.6.0-1.fc41.x86_64
`
	env := platform.Env{
		PackageManager: platform.PMDnf,
		Runner:         checktest.New().Without("needs-restarting").Outputs(out),
	}

	fs, err := dnfChecker(t, dnfApplies).Check(context.Background(), env)

	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("want a PartialError, got %v", err)
	}
	if !strings.Contains(partial.Reason, "dnf-utils") {
		t.Errorf("the reason should name the missing package: %q", partial.Reason)
	}
	find(t, fs, "updates.pending-security")
}

func TestBothDnfProbesFailingAreBothReported(t *testing.T) {
	out := dnfClean()
	delete(out, "dnf -q updateinfo list --security") // the fake errors on an unknown key
	env := platform.Env{
		PackageManager: platform.PMDnf,
		Runner:         checktest.New().Without("needs-restarting").Outputs(out),
	}

	_, err := dnfChecker(t, dnfApplies).Check(context.Background(), env)
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("want a PartialError, got %v", err)
	}
	if !strings.Contains(partial.Reason, "reboot") || !strings.Contains(partial.Reason, "security updates") {
		t.Errorf("both failures should be named: %q", partial.Reason)
	}
	// Only whether automatic updates are configured is answered.
	if partial.Covered != 1 || partial.Total != 3 {
		t.Errorf("coverage = %d/%d, want 1/3", partial.Covered, partial.Total)
	}
}

// A host with no systemd has not answered whether the timer is enabled.
func TestNoSystemctlIsACoverageGapNotADisabledTimer(t *testing.T) {
	env := platform.Env{
		PackageManager: platform.PMDnf,
		Runner: checktest.New().Without("systemctl").Outputs(map[string]string{
			"needs-restarting -r":               "Reboot should not be necessary.\n",
			"dnf -q updateinfo list --security": "",
		}),
	}

	fs, err := dnfChecker(t, dnfApplies).Check(context.Background(), env)
	for _, f := range fs {
		if f.ID == "updates.disabled" {
			t.Error("a host with no systemctl was reported as having automatic updates switched off")
		}
	}
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("want a PartialError naming what could not be consulted, got %v", err)
	}
	if !strings.Contains(partial.Reason, "systemctl") {
		t.Errorf("the gap does not say systemctl was unavailable: %q", partial.Reason)
	}
}

func TestAnAbsentTimerIsStillReportedAsDisabled(t *testing.T) {
	out := dnfClean()
	out["systemctl show dnf-automatic.timer --property=LoadState,UnitFileState"] = "LoadState=not-found\nUnitFileState=\n"
	fs, err := dnfChecker(t, dnfApplies).Check(context.Background(), dnfEnv(out))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID != "updates.disabled" {
		t.Errorf("expected one updates.disabled finding, got %v", ids(fs))
	}
}

func TestAnUnreadableAptConfigIsACoverageGap(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads through a mode-000 file")
	}
	path := filepath.Join(t.TempDir(), "20auto-upgrades")
	if err := os.WriteFile(path, []byte(`APT::Periodic::Unattended-Upgrade "1";`), 0o000); err != nil {
		t.Fatal(err)
	}
	c := New()
	c.AptConfigPath = path
	env := platform.Env{PackageManager: platform.PMApt, Runner: checktest.New().Outputs(map[string]string{
		"apt list --upgradable": "Listing...\n",
	})}

	fs, err := c.Check(context.Background(), env)
	for _, f := range fs {
		if f.ID == "updates.disabled" {
			t.Error("an unreadable config was reported as automatic updates being off")
		}
	}
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("want a PartialError, got %v", err)
	}
}

// Trimmed output of a real Fedora 44 (dnf5), which adds a header and a type column.
func TestDnf5SecurityAdvisoriesCounted(t *testing.T) {
	out := dnfClean()
	out["dnf -q updateinfo list --security"] = `Name                   Type     Severity                                          Package              Issued
FEDORA-2026-044e56d9ff security Moderate                         tar-2:1.35-9.fc44.x86_64 2026-09-09 04:47:08
FEDORA-2026-12f3f3d569 security Important                   openssl-1:3.5.9-1.fc44.x86_64 2026-10-03 01:09:41
FEDORA-2026-12f3f3d569 security Important              openssl-libs-1:3.5.9-1.fc44.x86_64 2026-10-03 01:09:41
`
	fs, err := dnfChecker(t, dnfApplies).Check(context.Background(), dnfEnv(out))
	if err != nil {
		t.Fatal(err)
	}
	if f := find(t, fs, "updates.pending-security"); f.Evidence["pending"] != "3" {
		t.Errorf("pending = %q, want 3", f.Evidence["pending"])
	}
}

// dnf-automatic ships apply_updates = no, so a stock config installs nothing.
func TestAnEnabledTimerThatOnlyDownloadsIsReported(t *testing.T) {
	c := dnfChecker(t, "")
	if err := os.WriteFile(c.DnfAutomaticDefaults, []byte("[commands]\napply_updates = no\nupgrade_type = default\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs, err := c.Check(context.Background(), dnfEnv(dnfClean()))
	if err != nil {
		t.Fatal(err)
	}
	f := find(t, fs, "updates.disabled")
	if f.Evidence["apply_updates"] != "no" || f.Evidence["timer"] != "enabled" || f.Evidence["config"] != c.DnfAutomaticConfig {
		t.Errorf("evidence = %v", f.Evidence)
	}
	if f.Remediation != model.RemediationAuto {
		t.Errorf("remediation = %v, want Auto: the fix is one key in one file", f.Remediation)
	}
}

func TestTheHostOverrideWinsOverTheShippedDefault(t *testing.T) {
	c := dnfChecker(t, "[commands]\napply_updates = yes\n")
	if err := os.WriteFile(c.DnfAutomaticDefaults, []byte("[commands]\napply_updates = no\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs, err := c.Check(context.Background(), dnfEnv(dnfClean()))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("an override applying updates is clean, got %v", ids(fs))
	}
}

// The fix has to start a timer, which no checkpoint reverses.
func TestADisabledTimerIsReview(t *testing.T) {
	out := dnfClean()
	out["systemctl show dnf-automatic.timer --property=LoadState,UnitFileState"] = "LoadState=loaded\nUnitFileState=disabled\n"
	fs, err := dnfChecker(t, "").Check(context.Background(), dnfEnv(out))
	if err != nil {
		t.Fatal(err)
	}
	f := find(t, fs, "updates.disabled")
	if f.Remediation != model.RemediationReview || f.Evidence["timer"] != "disabled" || f.Evidence["installed"] != "true" {
		t.Errorf("remediation %v, evidence %v", f.Remediation, f.Evidence)
	}
}

func TestDnf5AnswersNeedsRestartingAsASubcommand(t *testing.T) {
	out := dnfClean()
	delete(out, "needs-restarting -r")
	out["dnf needs-restarting -r"] = "Core libraries or services have been updated since boot-up:\n  * kernel\n\nReboot is required to fully utilize these updates.\n"
	env := platform.Env{PackageManager: platform.PMDnf, Runner: checktest.New().Without("needs-restarting").Outputs(out)}
	fs, err := dnfChecker(t, dnfApplies).Check(context.Background(), env)
	if err != nil {
		t.Fatalf("dnf needs-restarting answered; want no coverage gap, got %v", err)
	}
	find(t, fs, "updates.reboot-required")
}

func TestAnUnreadableDnfAutomaticConfigIsACoverageGap(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	c := dnfChecker(t, dnfApplies)
	if err := os.Chmod(c.DnfAutomaticConfig, 0); err != nil {
		t.Fatal(err)
	}
	fs, err := c.Check(context.Background(), dnfEnv(dnfClean()))
	var partial *check.PartialError
	if !errors.As(err, &partial) || !strings.Contains(partial.Reason, "installs updates") {
		t.Fatalf("want a PartialError about the config, got %v", err)
	}
	for _, f := range fs {
		if f.ID == "updates.disabled" {
			t.Error("an unreadable config was reported as automatic updates being off")
		}
	}
}

func TestDnfAllThreeProbesFailingReturnsPlainError(t *testing.T) {
	env := platform.Env{
		PackageManager: platform.PMDnf,
		Runner:         checktest.New().Without("systemctl", "needs-restarting"),
	}
	fs, err := dnfChecker(t, dnfApplies).Check(context.Background(), env)
	if err == nil {
		t.Fatal("expected an error when all dnf probes fail")
	}
	var partial *check.PartialError
	if errors.As(err, &partial) {
		t.Fatalf("want plain error when 0/3 probes succeed, got PartialError: %v", partial)
	}
	if len(fs) != 0 {
		t.Errorf("want no findings on total failure, got %v", ids(fs))
	}
}

func TestDnfProbe1FailureOmitsConfiguredClaim(t *testing.T) {
	env := platform.Env{
		PackageManager: platform.PMDnf,
		Runner: checktest.New().Without("systemctl").Outputs(map[string]string{
			"needs-restarting -r":               "Reboot should not be necessary.\n",
			"dnf -q updateinfo list --security": "",
		}),
	}
	_, err := dnfChecker(t, dnfApplies).Check(context.Background(), env)
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("want PartialError, got %v", err)
	}
	if strings.Contains(partial.Reason, "checked that automatic updates are configured") {
		t.Errorf("probe 1 failed, reason must not claim config was checked: %q", partial.Reason)
	}
}

func TestSysstatEnabledCommentAndUnquoted(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want bool
	}{
		{"commented true", "# ENABLED=\"true\"\nENABLED=\"false\"\n", false},
		{"only commented true", "# ENABLED=\"true\"\n", false},
		{"unquoted true", "ENABLED=true\n", true},
		{"quoted true", "ENABLED=\"true\"\n", true},
		{"single quoted true", "ENABLED='true'\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := sysstatEnabled([]byte(tc.body)); got != tc.want {
				t.Errorf("sysstatEnabled(%q) = %v, want %v", tc.body, got, tc.want)
			}
		})
	}
}

func TestPamModulePresentGlob(t *testing.T) {
	dir := t.TempDir()
	multiarch := filepath.Join(dir, "riscv64-linux-gnu", "security")
	if err := os.MkdirAll(multiarch, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(multiarch, "pam_pwquality.so"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	pattern := filepath.Join(dir, "*", "security", "pam_pwquality.so")
	if !pamModulePresent([]string{pattern}) {
		t.Errorf("expected glob %q to match installed module", pattern)
	}
}

func TestAptUnattendedEnabledNonZeroInterval(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "20auto-upgrades")
	if err := os.WriteFile(p, []byte("APT::Periodic::Unattended-Upgrade \"7\";\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	enabled, ok := aptUnattendedEnabled(p)
	if !ok || !enabled {
		t.Errorf("aptUnattendedEnabled(\"7\") = (%v, %v), want (true, true)", enabled, ok)
	}
	if err := os.WriteFile(p, []byte("APT::Periodic::Unattended-Upgrade \"0\";\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	enabled, ok = aptUnattendedEnabled(p)
	if !ok || enabled {
		t.Errorf("aptUnattendedEnabled(\"0\") = (%v, %v), want (false, true)", enabled, ok)
	}
	// apt.systemd.daily runs on every timer with an empty interval.
	if err := os.WriteFile(p, []byte("APT::Periodic::Unattended-Upgrade \"\";\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	enabled, ok = aptUnattendedEnabled(p)
	if !ok || !enabled {
		t.Errorf("aptUnattendedEnabled(\"\") = (%v, %v), want (true, true)", enabled, ok)
	}
}
