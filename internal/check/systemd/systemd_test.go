package systemd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check/checktest"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

var showArgv = []string{"systemctl", "show", "*.service", "--property=" + strings.Join(showProperties, ",")}

// unitRecord renders one record in the format of `systemctl show`.
func unitRecord(props map[string]string) string {
	// This differs from the request order; the parser must key by name.
	order := []string{"FragmentPath", "DropInPaths", "User", "PrivateTmp", "ProtectHome", "Id", "ProtectSystem", "LoadState", "NoNewPrivileges"}
	var b strings.Builder
	for _, k := range order {
		if v, ok := props[k]; ok {
			b.WriteString(k + "=" + v + "\n")
		}
	}
	return b.String()
}

// operatorUnit is a hand-installed service with every protection off.
func operatorUnit(id string, over map[string]string) string {
	props := map[string]string{
		"Id":              id,
		"LoadState":       "loaded",
		"FragmentPath":    "/etc/systemd/system/" + id,
		"User":            "",
		"NoNewPrivileges": "no",
		"ProtectSystem":   "no",
		"ProtectHome":     "no",
		"PrivateTmp":      "no",
	}
	for k, v := range over {
		props[k] = v
	}
	return unitRecord(props)
}

func scan(t *testing.T, show string) []model.Finding {
	t.Helper()
	r := checktest.New().Script(show, showArgv...)
	c := New()
	c.UnitFileDirs = nil
	fs, err := c.Check(context.Background(), platform.Env{
		ServiceManager: platform.SMSystemd, Runner: r,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if err := f.Validate(); err != nil {
			t.Errorf("%s: invalid finding: %v", f.ID, err)
		}
	}
	return fs
}

func ids(fs []model.Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.ID
	}
	return out
}

func find(fs []model.Finding, id, service string) (model.Finding, bool) {
	for _, f := range fs {
		if f.ID == id && f.Service == service {
			return f, true
		}
	}
	return model.Finding{}, false
}

func TestUnhardenedOperatorUnitIsFlagged(t *testing.T) {
	fs := scan(t, operatorUnit("gitea.service", nil))

	for want, kind := range map[string]model.RemediationKind{
		"systemd.no-new-privileges": model.RemediationReview,
		"systemd.protect-system":    model.RemediationReview,
		"systemd.protect-home":      model.RemediationReview,
		"systemd.private-tmp":       model.RemediationReview,
	} {
		f, ok := find(fs, want, "gitea.service")
		if !ok {
			t.Fatalf("expected %s, got %v", want, ids(fs))
		}
		if f.Evidence["unit"] != "/etc/systemd/system/gitea.service" {
			t.Errorf("%s: evidence names %q", want, f.Evidence["unit"])
		}
		if !strings.Contains(f.HowToFix, "/etc/systemd/system/gitea.service.d/50-hostveil.conf") {
			t.Errorf("%s: how-to-fix does not name the drop-in:\n%s", want, f.HowToFix)
		}
		if !strings.Contains(f.HowToFix, "systemctl restart gitea.service") {
			t.Errorf("%s: how-to-fix must say the change needs a restart:\n%s", want, f.HowToFix)
		}
		if f.Remediation != kind {
			t.Errorf("%s: remediation = %v, want %v", want, f.Remediation, kind)
		}
		if got := f.Metadata["dropin"]; got != "/etc/systemd/system/gitea.service.d/50-hostveil.conf" {
			t.Errorf("%s: metadata[dropin] = %q", want, got)
		}
	}
}

func TestHardenedUnitIsClean(t *testing.T) {
	fs := scan(t, operatorUnit("gitea.service", map[string]string{
		"User":            "gitea",
		"NoNewPrivileges": "yes",
		"ProtectSystem":   "full",
		"ProtectHome":     "yes",
		"PrivateTmp":      "yes",
	}))
	if len(fs) != 0 {
		t.Errorf("a hardened unit produced findings: %v", ids(fs))
	}
}

func TestDistributionUnitsAreNotAudited(t *testing.T) {
	show := unitRecord(map[string]string{
		"Id": "sshd.service", "LoadState": "loaded",
		"FragmentPath":  "/usr/lib/systemd/system/sshd.service",
		"User":          "",
		"ProtectSystem": "no", "ProtectHome": "no", "PrivateTmp": "no", "NoNewPrivileges": "no",
	})
	if fs := scan(t, show); len(fs) != 0 {
		t.Errorf("a packaged unit must not be reported: %v", ids(fs))
	}
}

func TestUsrLocalUnitsAreAudited(t *testing.T) {
	show := unitRecord(map[string]string{
		"Id": "app.service", "LoadState": "loaded",
		"FragmentPath":    "/usr/local/lib/systemd/system/app.service",
		"NoNewPrivileges": "no",
	})
	if _, ok := find(scan(t, show), "systemd.no-new-privileges", "app.service"); !ok {
		t.Error("/usr/local/lib/systemd/system is where an operator installs a unit by hand")
	}
}

func TestUnloadedUnitsAreSkipped(t *testing.T) {
	show := unitRecord(map[string]string{
		"Id": "gone.service", "LoadState": "not-found",
		"FragmentPath": "", "NoNewPrivileges": "no",
	})
	if fs := scan(t, show); len(fs) != 0 {
		t.Errorf("an unloaded unit must not be reported: %v", ids(fs))
	}
}

// An older systemd prints nothing for a property it does not implement, which is no
// evidence that the protection is off.
func TestUnknownPropertyIsNotAFinding(t *testing.T) {
	show := unitRecord(map[string]string{
		"Id": "app.service", "LoadState": "loaded",
		"FragmentPath": "/etc/systemd/system/app.service",
		// The other three are absent.
		"NoNewPrivileges": "no",
	})
	fs := scan(t, show)
	if len(fs) != 1 || fs[0].ID != "systemd.no-new-privileges" {
		t.Errorf("only the property systemd answered about should be judged, got %v", ids(fs))
	}
}

// NoNewPrivileges matters more for a non-root service, and the filesystem
// protections matter more for a root one.
func TestSeverityFollowsTheAccount(t *testing.T) {
	asRoot := scan(t, operatorUnit("root.service", nil))
	asUser := scan(t, operatorUnit("user.service", map[string]string{"User": "gitea"}))

	nnpRoot, _ := find(asRoot, "systemd.no-new-privileges", "root.service")
	nnpUser, _ := find(asUser, "systemd.no-new-privileges", "user.service")
	if nnpRoot.Severity != model.SeverityLow || nnpUser.Severity != model.SeverityMedium {
		t.Errorf("no-new-privileges: root=%v user=%v, want Low and Medium",
			nnpRoot.Severity, nnpUser.Severity)
	}

	sysRoot, _ := find(asRoot, "systemd.protect-system", "root.service")
	sysUser, _ := find(asUser, "systemd.protect-system", "user.service")
	if sysRoot.Severity != model.SeverityMedium || sysUser.Severity != model.SeverityLow {
		t.Errorf("protect-system: root=%v user=%v, want Medium and Low",
			sysRoot.Severity, sysUser.Severity)
	}

	if got := nnpRoot.Evidence["runs as"]; got != "root (no User= set)" {
		t.Errorf("evidence should say the unit sets no User=, got %q", got)
	}
	if got := nnpUser.Evidence["runs as"]; got != "gitea" {
		t.Errorf("evidence = %q, want the account", got)
	}
}

func TestSeveralUnitsInOneCall(t *testing.T) {
	show := operatorUnit("a.service", map[string]string{"NoNewPrivileges": "yes", "ProtectSystem": "full", "ProtectHome": "yes", "PrivateTmp": "yes"}) +
		"\n" + operatorUnit("b.service", map[string]string{"ProtectSystem": "full", "ProtectHome": "yes", "PrivateTmp": "yes"}) +
		"\n" + unitRecord(map[string]string{"Id": "c.service", "LoadState": "loaded", "FragmentPath": "/usr/lib/systemd/system/c.service", "PrivateTmp": "no"})

	fs := scan(t, show)
	if len(fs) != 1 {
		t.Fatalf("want exactly b.service's one finding, got %v", ids(fs))
	}
	if fs[0].Service != "b.service" || fs[0].ID != "systemd.no-new-privileges" {
		t.Errorf("wrong finding: %s on %s", fs[0].ID, fs[0].Service)
	}
}

func TestParseKeepsEqualsInsideAValue(t *testing.T) {
	us := parseUnits("Id=x.service\nUser=a=b\n")
	if len(us) != 1 || us[0].User != "a=b" {
		t.Errorf("parsed %+v", us)
	}
}

// A host systemd cannot answer for must be skipped, never scored as clean.
func TestAvailability(t *testing.T) {
	ctx := context.Background()
	c := New()

	up := checktest.New().Script("Version=257\n", "systemctl", "show", "--property=Version")
	if ok, reason := c.Available(ctx, platform.Env{ServiceManager: platform.SMSystemd, Runner: up}); !ok {
		t.Errorf("a systemd host should be available: %q", reason)
	}
	dead := checktest.New() // systemctl present, nothing scripted, so it errors
	ok, reason := c.Available(ctx, platform.Env{ServiceManager: platform.SMSystemd, Runner: dead})
	if ok {
		t.Error("systemctl on PATH is not the same as systemd answering")
	}
	if reason == "" {
		t.Error("a skip needs a reason or the domain reads as unexplained")
	}
	if ok, reason := c.Available(ctx, platform.Env{ServiceManager: platform.SMOpenRC, Runner: up}); ok || reason == "" {
		t.Errorf("a non-systemd host is a clean skip, got ok=%v reason=%q", ok, reason)
	}
	if ok, _ := c.Available(ctx, platform.Env{ServiceManager: platform.SMSystemd, Runner: checktest.New().Only()}); ok {
		t.Error("no systemctl on the host at all is a skip")
	}
}

func TestEnumerationFailureIsAnError(t *testing.T) {
	_, err := New().Check(context.Background(), platform.Env{
		ServiceManager: platform.SMSystemd, Runner: checktest.New(),
	})
	if err == nil {
		t.Fatal("a systemctl that would not answer must not read as a host with no units")
	}
}

// ProtectSystem prints no/yes/full/strict and ProtectHome no/yes/read-only/tmpfs, so
// "strict" and "read-only" are protection on.
func TestEnumeratedProtectionsAreNotBooleans(t *testing.T) {
	for _, tc := range []struct {
		protectSystem, protectHome string
		wantFindings               int
	}{
		{"strict", "read-only", 0},
		{"full", "yes", 0},
		{"yes", "tmpfs", 0},
		{"no", "yes", 1},
		{"strict", "no", 1},
		{"no", "no", 2},
	} {
		show := operatorUnit("app.service", map[string]string{
			"NoNewPrivileges": "yes", "PrivateTmp": "yes",
			"ProtectSystem": tc.protectSystem, "ProtectHome": tc.protectHome,
		})
		if fs := scan(t, show); len(fs) != tc.wantFindings {
			t.Errorf("ProtectSystem=%s ProtectHome=%s: got %v, want %d finding(s)",
				tc.protectSystem, tc.protectHome, ids(fs), tc.wantFindings)
		}
	}
}

// realShowOutput is `systemctl show '*.service' --property=...` copied from a
// Fedora 44 host. Its property order differs from the requested one.
const realShowOutput = `Id=chronyd.service
LoadState=loaded
FragmentPath=/usr/lib/systemd/system/chronyd.service
User=chrony
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
NoNewPrivileges=no

Id=accounts-daemon.service
LoadState=loaded
FragmentPath=/usr/lib/systemd/system/accounts-daemon.service
User=
PrivateTmp=no
ProtectHome=no
ProtectSystem=strict
NoNewPrivileges=no
`

func TestParsesRealSystemctlOutput(t *testing.T) {
	us := parseUnits(realShowOutput)
	if len(us) != 2 {
		t.Fatalf("parsed %d units, want 2", len(us))
	}
	if us[0].ID != "chronyd.service" || us[0].User != "chrony" ||
		us[0].ProtectSystem != "strict" || us[0].PrivateTmp != "yes" {
		t.Errorf("first record read wrong: %+v", us[0])
	}
	if !us[1].root() || us[1].User != "" {
		t.Errorf("an unset User= is root: %+v", us[1])
	}
	if us[0].root() {
		t.Errorf("a unit with User=chrony is not root: %+v", us[0])
	}
	// Both are packaged units, which are not audited.
	c := New()
	for _, u := range us {
		if c.operatorInstalled(u) {
			t.Errorf("%s is a distribution unit", u.ID)
		}
	}
}

// The finding stays, but there is no file to create: the metadata the fix reads is
// empty and the instruction names the drop-in that decides.
func TestAUnitWhoseDropInsOutrankUsOffersNoFileToWrite(t *testing.T) {
	fs := scan(t, operatorUnit("gitea.service", map[string]string{
		"DropInPaths": "/etc/systemd/system/gitea.service.d/zz-operator.conf",
	}))
	f, ok := find(fs, "systemd.no-new-privileges", "gitea.service")
	if !ok {
		t.Fatalf("the finding disappeared; it is still true, only unfixable by a new file: %v", ids(fs))
	}
	if f.Metadata["dropin"] != "" {
		t.Errorf("dropin = %q, want empty; every name Hostveil would write sorts before "+
			"zz-operator.conf, so systemd would apply that one last", f.Metadata["dropin"])
	}
	if !strings.Contains(f.HowToFix, "zz-operator.conf") {
		t.Errorf("the instruction does not name the file that outranks it:\n%s", f.HowToFix)
	}
}

func TestAVendorDropInThatSortsBeforeUsChangesNothing(t *testing.T) {
	fs := scan(t, operatorUnit("gitea.service", map[string]string{
		"DropInPaths": "/usr/lib/systemd/system/service.d/10-timeout-abort.conf",
	}))
	f, ok := find(fs, "systemd.no-new-privileges", "gitea.service")
	if !ok {
		t.Fatal("finding missing")
	}
	if want := "/etc/systemd/system/gitea.service.d/50-hostveil.conf"; f.Metadata["dropin"] != want {
		t.Errorf("dropin = %q, want %q", f.Metadata["dropin"], want)
	}
}

func TestAUnitSystemdHasNotLoadedIsAudited(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"backup.service", "loaded.service", "tpl@.service", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("[Service]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	props := "--property=" + strings.Join(showProperties, ",")
	r := checktest.New().
		Script(operatorUnit("loaded.service", nil), showArgv...).
		Script(operatorUnit("backup.service", nil), "systemctl", "show", "backup.service", props)
	c := &Checker{UnitDirs: []string{"/etc/systemd/system/"}, UnitFileDirs: []string{dir}}
	fs, err := c.Check(context.Background(), platform.Env{ServiceManager: platform.SMSystemd, Runner: r})
	if err != nil {
		t.Fatal(err)
	}
	services := map[string]bool{}
	for _, f := range fs {
		services[f.Service] = true
	}
	if !services["backup.service"] || !services["loaded.service"] {
		t.Errorf("both units must be audited, got %v", services)
	}
}

func TestANumericRootUserIsRoot(t *testing.T) {
	if !(unit{User: "0"}).root() {
		t.Error("User=0 runs as root")
	}
	if (unit{User: "1000"}).root() {
		t.Error("User=1000 does not run as root")
	}
}
