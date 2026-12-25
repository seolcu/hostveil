package sysctl

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/check/checktest"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

func writeKeys(t *testing.T, keys map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for key, val := range keys {
		path := filepath.Join(root, strings.ReplaceAll(key, ".", "/"))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(val+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// checkerFor points the checker at a fake /proc/sys, an empty configuration search
// path and a host outside any container, so the machine running the test does not
// affect the result.
func checkerFor(root string) *Checker {
	c := New()
	c.Root = root
	c.ConfDirs = []string{filepath.Join(root, "no-such-sysctl.d")}
	c.ConfFile = filepath.Join(root, "no-such-sysctl.conf")
	c.InContainer = onAHost
	return c
}

func onAHost() (bool, string) { return false, "" }

func inAContainer() (bool, string) { return true, "this is a container (/.dockerenv)" }

// withConf gives the checker a sysctl.d directory holding dropIns and, when legacy
// is non-empty, an /etc/sysctl.conf holding it.
func withConf(t *testing.T, c *Checker, dropIns map[string]string, legacy string) *Checker {
	t.Helper()
	dir := t.TempDir()
	for name, body := range dropIns {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	c.ConfDirs = []string{dir}
	if legacy != "" {
		// Outside dir, where it would be sorted in as a drop-in.
		c.ConfFile = filepath.Join(t.TempDir(), "sysctl.conf")
		if err := os.WriteFile(c.ConfFile, []byte(legacy), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func idsOf(fs []model.Finding) map[string]model.Finding {
	m := map[string]model.Finding{}
	for _, f := range fs {
		m[f.ID] = f
	}
	return m
}

var weakHost = map[string]string{
	"kernel.kptr_restrict":               "0",
	"kernel.dmesg_restrict":              "0",
	"kernel.sysrq":                       "1",
	"kernel.yama.ptrace_scope":           "0",
	"net.ipv4.tcp_syncookies":            "0",
	"net.ipv4.conf.all.accept_redirects": "1",
	"net.ipv4.conf.all.rp_filter":        "0",
	"fs.protected_symlinks":              "0",
	"fs.protected_hardlinks":             "1",
}

func TestWeakValuesAreFlagged(t *testing.T) {
	fs, err := checkerFor(writeKeys(t, weakHost)).Check(context.Background(), platform.Env{})
	if err != nil {
		t.Fatal(err)
	}
	got := idsOf(fs)
	for _, want := range []string{
		"sysctl.kptr-restrict", "sysctl.dmesg-restrict", "sysctl.sysrq",
		"sysctl.ptrace-scope", "sysctl.syncookies", "sysctl.accept-redirects",
		"sysctl.rp-filter", "sysctl.protected-links",
	} {
		if _, ok := got[want]; !ok {
			t.Errorf("expected %s, got %v", want, fs)
		}
	}
	for _, f := range fs {
		if err := f.Validate(); err != nil {
			t.Errorf("%s: invalid finding: %v", f.ID, err)
		}
		wantKind := model.RemediationAuto
		if f.ID == "sysctl.rp-filter" || f.ID == "sysctl.sysrq" {
			wantKind = model.RemediationReview
		}
		if f.Remediation != wantKind {
			t.Errorf("%s: remediation = %v, want %v", f.ID, f.Remediation, wantKind)
		}
		// The fix is built from this evidence.
		if f.Evidence["set"] == "" {
			t.Errorf("%s: no 'set' evidence, so no fix can be built from it", f.ID)
		}
		for _, kv := range strings.Split(f.Evidence["set"], ",") {
			k, _, ok := strings.Cut(kv, "=")
			if !ok || k == "" {
				t.Errorf("%s: malformed 'set' evidence %q", f.ID, f.Evidence["set"])
			}
		}
		if !strings.Contains(f.HowToFix, "/etc/sysctl.d") || !strings.Contains(f.HowToFix, "sysctl --system") {
			t.Errorf("%s: how-to-fix must carry the drop-in path and apply command: %q", f.ID, f.HowToFix)
		}
	}
	if ev := got["sysctl.protected-links"].Evidence["value"]; !strings.Contains(ev, "fs.protected_symlinks=0") {
		t.Errorf("protected-links evidence should name the weak key, got %q", ev)
	}
}

func TestHardenedHostIsClean(t *testing.T) {
	fs, err := checkerFor(writeKeys(t, map[string]string{
		"kernel.kptr_restrict":               "1",
		"kernel.dmesg_restrict":              "1",
		"kernel.sysrq":                       "176", // restricted bitmask
		"kernel.yama.ptrace_scope":           "1",
		"net.ipv4.tcp_syncookies":            "1",
		"net.ipv4.conf.all.accept_redirects": "0",
		"net.ipv4.conf.all.rp_filter":        "2", // loose counts too
		"fs.protected_symlinks":              "1",
		"fs.protected_hardlinks":             "1",
	})).Check(context.Background(), platform.Env{})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("hardened host produced findings: %v", fs)
	}
}

func TestAbsentKeysAreSilentlyFine(t *testing.T) {
	fs, err := checkerFor(writeKeys(t, map[string]string{
		"kernel.kptr_restrict": "1",
	})).Check(context.Background(), platform.Env{})
	if err != nil {
		t.Fatalf("absent keys must not error: %v", err)
	}
	if len(fs) != 0 {
		t.Errorf("absent keys must not produce findings, got %v", fs)
	}
}

func TestUnreadableKeyIsPartial(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission bits do not bind root")
	}
	root := writeKeys(t, weakHost)
	locked := filepath.Join(root, "net/ipv4/tcp_syncookies")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	fs, err := checkerFor(root).Check(context.Background(), platform.Env{})
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("want PartialError for an unreadable key, got %v", err)
	}
	if !strings.Contains(partial.Reason, "net.ipv4.tcp_syncookies") {
		t.Errorf("reason should name the unread key: %q", partial.Reason)
	}
	if len(fs) == 0 {
		t.Error("the readable keys should still have been audited")
	}
	if _, ok := idsOf(fs)["sysctl.syncookies"]; ok {
		t.Error("an unread key must not be guessed into a finding")
	}
}

// Ubuntu symlinks /etc/sysctl.d/99-sysctl.conf to /etc/sysctl.conf, so a value set
// there overrides the drop-in the fix writes.
func TestLegacyConfFileIsNamedAsTheOrigin(t *testing.T) {
	c := withConf(t, checkerFor(writeKeys(t, weakHost)), map[string]string{
		"10-distro.conf": "kernel.dmesg_restrict = 1\n",
	}, "# operator settings\nkernel.dmesg_restrict = 0\n")

	fs, err := c.Check(context.Background(), platform.Env{})
	if err != nil {
		t.Fatal(err)
	}
	f := idsOf(fs)["sysctl.dmesg-restrict"]

	if got := f.Evidence["set-by"]; got != c.ConfFile+":2" {
		t.Errorf("set-by = %q, want %q; the legacy file is read after every drop-in", got, c.ConfFile+":2")
	}
	if strings.Contains(f.HowToFix, "Add `") {
		t.Errorf("how-to-fix still recommends a drop-in that would be overridden:\n%s", f.HowToFix)
	}
	if !strings.Contains(f.HowToFix, c.ConfFile) {
		t.Errorf("how-to-fix must name the file to edit:\n%s", f.HowToFix)
	}
}

func TestTheLastDropInWins(t *testing.T) {
	c := withConf(t, checkerFor(writeKeys(t, weakHost)), map[string]string{
		"10-distro.conf": "kernel.dmesg_restrict = 1\n",
		"90-local.conf":  "kernel.dmesg_restrict = 0\n",
	}, "")

	fs, err := c.Check(context.Background(), platform.Env{})
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(c.ConfDirs[0], "90-local.conf") + ":1"
	if got := idsOf(fs)["sysctl.dmesg-restrict"].Evidence["set-by"]; got != want {
		t.Errorf("set-by = %q, want %q", got, want)
	}
}

// Something set the parameter at runtime, and the file already has the right value.
func TestAFileSettingADifferentValueIsNotTheOrigin(t *testing.T) {
	c := withConf(t, checkerFor(writeKeys(t, weakHost)), map[string]string{
		"90-local.conf": "kernel.dmesg_restrict = 1\n",
	}, "")

	fs, err := c.Check(context.Background(), platform.Env{})
	if err != nil {
		t.Fatal(err)
	}
	f := idsOf(fs)["sysctl.dmesg-restrict"]
	if got := f.Evidence["set-by"]; got != "" {
		t.Errorf("set-by = %q, want none: that file sets 1 and the kernel is running 0", got)
	}
	if !strings.Contains(f.HowToFix, "/etc/sysctl.d") {
		t.Errorf("with no origin the drop-in advice is right:\n%s", f.HowToFix)
	}
}

func TestNoOriginWhenNoFileSetsTheKey(t *testing.T) {
	c := withConf(t, checkerFor(writeKeys(t, weakHost)), map[string]string{
		"90-local.conf": "# nothing relevant\nvm.swappiness = 10\n",
	}, "")

	fs, err := c.Check(context.Background(), platform.Env{})
	if err != nil {
		t.Fatal(err)
	}
	if got := idsOf(fs)["sysctl.dmesg-restrict"].Evidence["set-by"]; got != "" {
		t.Errorf("set-by = %q, want none", got)
	}
}

func TestParseAssignment(t *testing.T) {
	for _, tc := range []struct {
		line string
		key  string
		val  int64
		ok   bool
	}{
		{"kernel.dmesg_restrict = 1", "kernel.dmesg_restrict", 1, true},
		{"kernel.dmesg_restrict=0", "kernel.dmesg_restrict", 0, true},
		{"  kernel.dmesg_restrict  =  1  ", "kernel.dmesg_restrict", 1, true},
		{"-kernel.dmesg_restrict = 1", "kernel.dmesg_restrict", 1, true},
		{"kernel/dmesg_restrict = 1", "kernel.dmesg_restrict", 1, true},
		{"# kernel.dmesg_restrict = 1", "", 0, false},
		{"; kernel.dmesg_restrict = 1", "", 0, false},
		{"", "", 0, false},
		{"kernel.dmesg_restrict", "", 0, false},
		// A glob selects many parameters, so rewriting it would change the others.
		{"net.ipv4.conf.*.accept_redirects = 1", "", 0, false},
		{"kernel.core_pattern = |/usr/share/apport", "", 0, false},
	} {
		key, val, ok := parseAssignment(tc.line)
		if key != tc.key || val != tc.val || ok != tc.ok {
			t.Errorf("parseAssignment(%q) = (%q, %d, %v), want (%q, %d, %v)",
				tc.line, key, val, ok, tc.key, tc.val, tc.ok)
		}
	}
}

func TestEarlierDirectoryMasksTheSameFileName(t *testing.T) {
	etc, lib := t.TempDir(), t.TempDir()
	for dir, body := range map[string]string{
		etc: "kernel.dmesg_restrict = 0\n",
		lib: "kernel.dmesg_restrict = 1\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, "50-x.conf"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := origins([]string{etc, lib}, "")
	if got["kernel.dmesg_restrict"].Path != filepath.Join(etc, "50-x.conf") {
		t.Errorf("masking failed: %+v", got["kernel.dmesg_restrict"])
	}
}

func TestAvailability(t *testing.T) {
	c := checkerFor(t.TempDir()) // no kernel/ subdir
	if ok, reason := c.Available(context.Background(), platform.Env{}); ok || reason == "" {
		t.Errorf("empty root should be a clean skip with a reason, got ok=%v reason=%q", ok, reason)
	}
	c = checkerFor(writeKeys(t, map[string]string{"kernel.kptr_restrict": "1"}))
	if ok, _ := c.Available(context.Background(), platform.Env{}); !ok {
		t.Error("a readable /proc/sys/kernel should be available")
	}
}

func TestGarbageValueIsPartialNotGuessed(t *testing.T) {
	root := writeKeys(t, map[string]string{"kernel.kptr_restrict": "banana"})
	fs, err := checkerFor(root).Check(context.Background(), platform.Env{})
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("want PartialError for an unparseable value, got %v", err)
	}
	if len(fs) != 0 {
		t.Errorf("no finding should be invented from garbage, got %v", fs)
	}
}

// The value is the host kernel's and no file written in the container can change
// it, so the finding stays and only the fix is withdrawn.
func TestInAContainerTheFindingStaysAndTheFixDoesNot(t *testing.T) {
	root := writeKeys(t, map[string]string{"kernel.yama.ptrace_scope": "0"})
	c := checkerFor(root)
	c.InContainer = inAContainer

	fs, err := c.Check(context.Background(), platform.Env{})
	if err != nil {
		t.Fatal(err)
	}

	var got *model.Finding
	for i := range fs {
		if fs[i].ID == "sysctl.ptrace-scope" {
			got = &fs[i]
		}
	}
	if got == nil {
		t.Fatalf("the host kernel really is weak and the finding must survive, got %v", fs)
	}
	if got.Remediation != model.RemediationManual {
		t.Errorf("remediation = %v, want manual: a fix that writes a file it knows cannot "+
			"take effect is worse than no fix", got.Remediation)
	}
	if got.WhyNoFix == "" {
		t.Error("a finding with no fix and no reason is the gap WhyNoFix exists to close")
	}
	for _, want := range []string{"container", "host"} {
		if !strings.Contains(strings.ToLower(got.HowToFix), want) {
			t.Errorf("how-to-fix does not mention %q, so it does not say where the value "+
				"has to be set:\n  %s", want, got.HowToFix)
		}
	}
	if got.Evidence["scanned_from"] == "" {
		t.Error("nothing in the evidence records that this was read from inside a container")
	}
}

func TestOnAHostTheFixIsStillOffered(t *testing.T) {
	root := writeKeys(t, map[string]string{"kernel.yama.ptrace_scope": "0"})
	fs, err := checkerFor(root).Check(context.Background(), platform.Env{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.ID != "sysctl.ptrace-scope" {
			continue
		}
		if f.Remediation != model.RemediationAuto {
			t.Errorf("remediation = %v, want auto", f.Remediation)
		}
		if f.WhyNoFix != "" {
			t.Errorf("a fixable finding must carry no WhyNoFix, got %q", f.WhyNoFix)
		}
	}
}

// A protocol nothing has loaded is Auto. A loaded one and usb-storage stay Review,
// and an unreadable list leaves them all Review with no "loaded" evidence.
func TestModuleFindingsFollowProcModules(t *testing.T) {
	dir := t.TempDir()
	mods := filepath.Join(dir, "modules")
	if err := os.WriteFile(mods, []byte("sctp 409600 4 - Live 0x0\nusb_storage 77824 0 - Live 0x0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(procModules string) map[string]model.Finding {
		c := &Checker{Root: t.TempDir(), ModprobePath: filepath.Join(dir, "absent.conf"), ProcModules: procModules,
			InContainer: func() (bool, string) { return false, "" }}
		fs, err := c.Check(context.Background(), checktest.New().Env())
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]model.Finding{}
		for _, f := range fs {
			out[f.ID] = f
		}
		return out
	}
	got := run(mods)
	for id, want := range map[string]model.RemediationKind{
		"sysctl.module-dccp":       model.RemediationAuto,
		"sysctl.module-rds":        model.RemediationAuto,
		"sysctl.module-tipc":       model.RemediationAuto,
		"sysctl.module-sctp":       model.RemediationReview,
		"sysctl.module-usbstorage": model.RemediationReview,
	} {
		if got[id].Remediation != want {
			t.Errorf("%s: %v, want %v", id, got[id].Remediation, want)
		}
	}
	if got["sysctl.module-sctp"].Evidence["loaded"] != "yes" || got["sysctl.module-usbstorage"].Evidence["loaded"] != "yes" {
		t.Errorf("loaded modules must say so: %v / %v", got["sysctl.module-sctp"].Evidence, got["sysctl.module-usbstorage"].Evidence)
	}
	for id, f := range run(filepath.Join(dir, "missing")) {
		if f.Remediation != model.RemediationReview || f.Evidence["loaded"] != "" {
			t.Errorf("unreadable /proc/modules: %s is %v with %v", id, f.Remediation, f.Evidence)
		}
	}
}

func TestAModuleBlockedInAnotherFileIsNotReported(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "blacklist.conf"), []byte("install usb_storage /bin/true\ninstall dccp /bin/false # CIS\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Checker{Root: t.TempDir(), ModprobePath: filepath.Join(dir, "99-hostveil-hardening.conf"),
		InContainer: func() (bool, string) { return false, "" }}
	fs, err := c.Check(context.Background(), checktest.New().Env())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.ID == "sysctl.module-usbstorage" || f.ID == "sysctl.module-dccp" {
			t.Errorf("%s is blocked in blacklist.conf and must not be reported", f.ID)
		}
	}
}

func TestModuleFindingsDemotedInContainerAndEarlierOriginWording(t *testing.T) {
	dir := t.TempDir()
	c := &Checker{
		Root:         t.TempDir(),
		ModprobePath: filepath.Join(dir, "99-hostveil-hardening.conf"),
		InContainer:  inAContainer,
	}
	fs, err := c.Check(context.Background(), checktest.New().Env())
	if err != nil {
		t.Fatal(err)
	}
	seenMod := false
	for _, f := range fs {
		if strings.HasPrefix(f.ID, "sysctl.module-") {
			seenMod = true
			if f.Remediation != model.RemediationManual || f.Evidence["scanned_from"] != "inside a container" {
				t.Errorf("%s inside container: rem=%v ev=%v", f.ID, f.Remediation, f.Evidence)
			}
		}
	}
	if !seenMod {
		t.Fatal("expected sysctl.module-* findings")
	}

	// An origin sorting before 60-hostveil-* must not be described as read last.
	confDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(confDir, "10-early.conf"), []byte("kernel.yama.ptrace_scope = 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := writeKeys(t, map[string]string{"kernel.yama.ptrace_scope": "0"})
	c2 := checkerFor(root)
	c2.ConfDirs = []string{confDir}
	fs2, err := c2.Check(context.Background(), platform.Env{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs2 {
		if f.ID == "sysctl.ptrace-scope" {
			if strings.Contains(f.HowToFix, "read after everything in /etc/sysctl.d") {
				t.Errorf("10-early.conf does not outrank 60-hostveil-*: %s", f.HowToFix)
			}
		}
	}
}

// The cases match what `modprobe -c` prints for the same files.
func TestAModuleBlockedByTheDistributionIsNotReported(t *testing.T) {
	etc, lib := t.TempDir(), t.TempDir()
	write := func(dir, name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dirs := []string{etc, lib}
	write(lib, "dist.conf", "install dccp /bin/false\n")
	if !moduleBlocked(modprobeConfig(dirs), "dccp") {
		t.Error("dccp is blocked in the distribution's directory")
	}
	write(etc, "dist.conf", "")
	if moduleBlocked(modprobeConfig(dirs), "dccp") {
		t.Error("the file of the same name in /etc hides the distribution's")
	}
	if !slices.Contains(New().ModprobeDirs, "/usr/lib/modprobe.d") {
		t.Error("the shipped checker does not read /usr/lib/modprobe.d")
	}
}

func TestUnconditionalSyncookiesAreOn(t *testing.T) {
	for _, r := range defaultRules() {
		if r.ID != "sysctl.syncookies" {
			continue
		}
		for value, want := range map[int64]bool{0: true, 1: false, 2: false} {
			if got := r.Flagged([]Reading{{Value: value, Present: true}}); got != want {
				t.Errorf("tcp_syncookies=%d: flagged = %v, want %v", value, got, want)
			}
		}
	}
}
