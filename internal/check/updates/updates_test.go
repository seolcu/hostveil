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

// aptChecker builds a checker whose two file paths point into a temp dir.
// enabled controls whether unattended-upgrades looks configured; reboot
// controls whether the reboot-required flag file exists.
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

// aptEnv scripts `apt list --upgradable`.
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

// The case the axis used to score 100 for: the mechanism is on, so the old
// check was satisfied, while the machine still runs the vulnerable code it
// already downloaded the fix for.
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

// Likewise: unattended-upgrades enabled and a backlog it never applied.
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
	// vim comes from -updates: a host pinned behind on feature updates is a
	// maintenance choice.
	if f.Evidence["pending"] != "2" {
		t.Errorf("pending = %q, want 2 (only the -security rows)", f.Evidence["pending"])
	}
	if f.Severity != model.SeverityMedium {
		t.Errorf("severity = %v, want medium for a small backlog", f.Severity)
	}
}

// A large backlog means automatic updates are configured but failing, which
// is worse than merely switched off: the operator believes it is handled.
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

// Not being able to list updates is a blind spot. The
// mechanism half of the domain was still covered, so this is Degraded.
func TestAptUnreadableUpgradeListIsPartial(t *testing.T) {
	env := platform.Env{PackageManager: platform.PMApt, Runner: checktest.New()}
	fs, err := aptChecker(t, false, false).Check(context.Background(), env)

	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("want a PartialError so the axis reports Degraded, got %v", err)
	}
	// What we did learn is still reported.
	find(t, fs, "updates.disabled")
}

func dnfEnv(outputs map[string]string) platform.Env {
	return platform.Env{PackageManager: platform.PMDnf, Runner: checktest.New().Outputs(outputs)}
}

func dnfClean() map[string]string {
	return map[string]string{
		// The checker asks whether the unit exists before asking whether it
		// is on, so that "systemctl is not here" cannot be read as "the timer
		// is off". A fixture that scripts only the second question describes
		// a host systemd never answered about.
		"systemctl show dnf-automatic.timer --property=LoadState,UnitFileState": "LoadState=loaded\nUnitFileState=enabled\n",
		"needs-restarting -r":               "No core libraries or services have been updated since boot-up.\nReboot should not be necessary.\n",
		"dnf -q updateinfo list --security": "",
	}
}

// dnfChecker reads dnf-automatic's config from a temp directory, with conf as the host override and no
// shipped defaults. An empty conf means no override file at all.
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

// `needs-restarting -r` exits NON-zero when a reboot is required, so reading
// its exit status would inverte the answer. The text is the signal.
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

// An answer matching neither phrase means the command did not tell us, which
// must not be read as "no reboot needed".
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

// TestAvailableByPackageManager pins the distinction between "looked and
// found nothing" and "could not look". Only apt and dnf have an
// auto-update mechanism this checker knows how to verify; on anything else
// it must skip so the axis is excluded as N/A, never scored as clean.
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

// TestCheckRejectsUnsupportedPackageManager guards the invariant from the
// other side: if Available ever stops filtering, Check must error (→ the
// axis is excluded). Nil findings would score 100.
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

// needs-restarting ships in dnf-utils, which a stock minimal Fedora, RHEL,
// or Rocky does not install. The reboot probe then came back unknown, the
// function returned right there, and `dnf updateinfo list security` never
// ran, so pending security updates went uncounted on every such host, while
// the domain reported only that a reboot could not be determined.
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

	// Still degraded: a reboot cannot be determined.
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("want a PartialError, got %v", err)
	}
	if !strings.Contains(partial.Reason, "dnf-utils") {
		t.Errorf("the reason should name the missing package: %q", partial.Reason)
	}
	// But the second probe ran, which is what this test checks.
	find(t, fs, "updates.pending-security")
}

// Both probes failing must read as both failing.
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
	// Three questions now: whether automatic updates are configured, whether
	// a reboot is pending, and whether anything is waiting. The first is
	// answered here, so one of three is covered.
	if partial.Covered != 1 || partial.Total != 3 {
		t.Errorf("coverage = %d/%d, want 1/3", partial.Covered, partial.Total)
	}
}

// "systemctl is not here" must not be reported as "automatic updates are off".
//
// `systemctl is-enabled` exits non-zero for a disabled unit and for a host
// with no systemd alike, and the checker read both as the positive claim that
// updates are switched off, on a machine where nothing had been consulted.
// That is the confusion the whole scanner is built to refuse, made in a
// domain whose finding is one of the most commonly acted on.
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

// A unit systemd does not have is a real answer: dnf-automatic is not
// installed, which is the finding. This is the one case where a non-zero exit
// means something.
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

// An apt config that cannot be read is not a config that says "off". An
// absent one is, though: nothing has configured unattended upgrades.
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

// The output below is `dnf -q updateinfo list --security` on a real Fedora 44
// (dnf5), trimmed. dnf5 adds a header row and a type column; the count is of
// security rows, and the header is not one.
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

// dnf-automatic ships apply_updates = no: an enabled timer on the stock
// config downloads updates and installs none. That is automatic updates not
// being enabled, and since the remedy is one key in one file it is Auto.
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

// dnf5 reads the shipped defaults and then /etc/dnf/automatic.conf over
// them, so a host override of one key is enough.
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

// A disabled timer is Review whatever the config says: the fix has to start
// something, which no checkpoint undoes on its own.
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

// dnf5 has no needs-restarting binary; the question goes to the dnf
// subcommand, and a Fedora 41+ host answers it.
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
}
