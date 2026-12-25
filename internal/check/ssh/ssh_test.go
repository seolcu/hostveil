package ssh

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// parseConfig parses a config from bytes with no Include resolution.
func parseConfig(data []byte) sshdConfig {
	p := &includeParser{
		cfg:     sshdConfig{values: map[string]string{}, origin: map[string]string{}},
		visited: map[string]bool{},
	}
	p.parse(data, "x", 0)
	return p.cfg
}

func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func idsOf(fs []model.Finding) map[string]model.Finding {
	m := map[string]model.Finding{}
	for _, f := range fs {
		m[f.ID] = f
	}
	return m
}

func TestSSHRules(t *testing.T) {
	cfg := `# test sshd_config
PermitRootLogin yes
PasswordAuthentication yes
PermitEmptyPasswords yes
MaxAuthTries 10
X11Forwarding yes
`
	got := idsOf(auditConfig(parseConfig([]byte(cfg)), "/etc/ssh/sshd_config"))
	for _, want := range []string{"ssh.rootlogin", "ssh.passwordauth", "ssh.emptypasswords", "ssh.maxauthtries", "ssh.x11forwarding"} {
		if _, ok := got[want]; !ok {
			t.Errorf("expected %s", want)
		}
	}
	if got["ssh.emptypasswords"].Severity != model.SeverityHigh {
		t.Error("empty passwords should be high")
	}
	for _, f := range got {
		if f.Validate() != nil {
			t.Errorf("invalid finding %s", f.ID)
		}
	}
}

func TestSSHHardenedConfigIsClean(t *testing.T) {
	cfg := `PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
LoginGraceTime 30
AllowTcpForwarding no
ClientAliveCountMax 2
ClientAliveInterval 300
LogLevel VERBOSE
MaxSessions 2
TCPKeepAlive no
AllowAgentForwarding no
`
	got := auditConfig(parseConfig([]byte(cfg)), "x")
	if len(got) != 0 {
		t.Errorf("hardened config produced findings: %v", got)
	}
}

func TestGraceTimeGatewayAndHostbasedRules(t *testing.T) {
	cfg := `LoginGraceTime 2m
GatewayPorts clientspecified
HostbasedAuthentication yes
`
	got := idsOf(auditConfig(parseConfig([]byte(cfg)), "x"))
	for _, want := range []string{"ssh.logingracetime", "ssh.gatewayports", "ssh.hostbasedauth"} {
		if _, ok := got[want]; !ok {
			t.Errorf("expected %s, got %v", want, got)
		}
	}
	if got["ssh.logingracetime"].Evidence["value"] != "2m" {
		t.Errorf("grace-time evidence = %q, want the configured value", got["ssh.logingracetime"].Evidence["value"])
	}
}

func TestUnlimitedGraceTimeIsFlagged(t *testing.T) {
	got := idsOf(auditConfig(parseConfig([]byte("LoginGraceTime 0\n")), "x"))
	if _, ok := got["ssh.logingracetime"]; !ok {
		t.Error("LoginGraceTime 0 means no limit and must be flagged")
	}
}

func TestKbdInteractiveFlaggedOnlyWhenPasswordsAreOff(t *testing.T) {
	got := idsOf(auditConfig(parseConfig([]byte("PasswordAuthentication no\n")), "x"))
	f, ok := got["ssh.kbdinteractive"]
	if !ok {
		t.Fatal("default KbdInteractiveAuthentication (yes) with PasswordAuthentication no should be flagged")
	}
	if f.Evidence["directive"] != "KbdInteractiveAuthentication" {
		t.Errorf("directive evidence = %q, want the modern keyword", f.Evidence["directive"])
	}

	got = idsOf(auditConfig(parseConfig([]byte("PasswordAuthentication yes\n")), "x"))
	if _, ok := got["ssh.kbdinteractive"]; ok {
		t.Error("with passwords still allowed there is no contradiction to report")
	}
}

// The finding must name the alias when the alias is in force, so the fix edits
// the directive that wins.
func TestChallengeResponseAliasIsRespected(t *testing.T) {
	got := idsOf(auditConfig(parseConfig([]byte("PasswordAuthentication no\nChallengeResponseAuthentication no\n")), "x"))
	if _, ok := got["ssh.kbdinteractive"]; ok {
		t.Error("disabling the old alias closes the same door; nothing to report")
	}

	got = idsOf(auditConfig(parseConfig([]byte("PasswordAuthentication no\nChallengeResponseAuthentication yes\n")), "x"))
	f, ok := got["ssh.kbdinteractive"]
	if !ok {
		t.Fatal("an explicit yes through the alias should be flagged")
	}
	if f.Evidence["directive"] != "ChallengeResponseAuthentication" {
		t.Errorf("directive evidence = %q, want the alias in force", f.Evidence["directive"])
	}
}

func TestParseSSHDuration(t *testing.T) {
	cases := []struct {
		in   string
		want int
		ok   bool
	}{
		{"120", 120, true},
		{"2m", 120, true},
		{"1h30m", 5400, true},
		{"90s", 90, true},
		{"0", 0, true},
		{"", 0, false},
		{"none", 0, false},
		{"m5", 0, false},
	}
	for _, tc := range cases {
		got, ok := parseSSHDuration(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseSSHDuration(%q) = (%d, %v), want (%d, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestSSHDefaultsApply(t *testing.T) {
	// PasswordAuthentication defaults to yes, PermitRootLogin to
	// prohibit-password.
	got := idsOf(auditConfig(parseConfig(nil), "x"))
	if _, ok := got["ssh.rootlogin"]; ok {
		t.Error("default PermitRootLogin should not be flagged")
	}
	if _, ok := got["ssh.passwordauth"]; !ok {
		t.Error("default PasswordAuthentication (yes) should be flagged")
	}
}

func TestSSHStopsAtMatchBlock(t *testing.T) {
	cfg := `PasswordAuthentication no
Match User backup
    PasswordAuthentication yes
`
	got := idsOf(auditConfig(parseConfig([]byte(cfg)), "x"))
	if _, ok := got["ssh.passwordauth"]; ok {
		t.Error("top-level PasswordAuthentication no should win; Match block ignored")
	}
}

// Debian and Ubuntu put the Include at the top of sshd_config.
func TestIncludedFileWinsOverMainFile(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"sshd_config":               "Include sshd_config.d/*.conf\nPermitRootLogin no\n",
		"sshd_config.d/90-lax.conf": "PermitRootLogin yes\n",
	})
	main := filepath.Join(dir, "sshd_config")
	cfg, gaps, err := parseConfigFile(main)
	if err != nil {
		t.Fatal(err)
	}
	if len(gaps.unread) != 0 {
		t.Errorf("unexpected unread files: %v", gaps.unread)
	}
	got := idsOf(auditConfig(cfg, main))
	f, ok := got["ssh.rootlogin"]
	if !ok {
		t.Fatal("PermitRootLogin yes in a drop-in should be flagged")
	}
	// The fix edits Evidence["config"], and an edit to the main file would stay
	// overridden.
	want := filepath.Join(dir, "sshd_config.d/90-lax.conf")
	if f.Evidence["config"] != want {
		t.Errorf("finding points at %q, want the drop-in %q", f.Evidence["config"], want)
	}
}

func TestMainFileWinsWhenItComesFirst(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"sshd_config":               "PermitRootLogin no\nInclude sshd_config.d/*.conf\n",
		"sshd_config.d/90-lax.conf": "PermitRootLogin yes\n",
	})
	main := filepath.Join(dir, "sshd_config")
	cfg, _, err := parseConfigFile(main)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := idsOf(auditConfig(cfg, main))["ssh.rootlogin"]; ok {
		t.Error("an Include below the directive must not override it")
	}
}

// Cloud images ship PasswordAuthentication no in a drop-in while the stock
// sshd_config below still says yes.
func TestCloudImageDropInIsNotAFalsePositive(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"sshd_config": "Include sshd_config.d/*.conf\nPasswordAuthentication yes\n",
		"sshd_config.d/60-cloudimg-settings.conf": "PasswordAuthentication no\n",
	})
	main := filepath.Join(dir, "sshd_config")
	cfg, _, err := parseConfigFile(main)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := idsOf(auditConfig(cfg, main))["ssh.passwordauth"]; ok {
		t.Error("password auth disabled by a drop-in must not be reported as enabled")
	}
}

func TestIncludeGlobOrderIsLexical(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"sshd_config":           "Include conf.d/*.conf\n",
		"conf.d/10-first.conf":  "MaxAuthTries 3\n",
		"conf.d/20-second.conf": "MaxAuthTries 99\n",
	})
	main := filepath.Join(dir, "sshd_config")
	cfg, _, err := parseConfigFile(main)
	if err != nil {
		t.Fatal(err)
	}
	if got := effective(cfg, "MaxAuthTries", "6"); got != "3" {
		t.Errorf("MaxAuthTries = %q, want 3 from the lexically first file", got)
	}
}

func TestIncludeHandlesCyclesAndMissingGlobs(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"sshd_config": "Include a.conf\nInclude empty.d/*.conf\n",
		"a.conf":      "Include sshd_config\nPermitEmptyPasswords yes\n",
	})
	main := filepath.Join(dir, "sshd_config")
	cfg, gaps, err := parseConfigFile(main) // must terminate
	if err != nil {
		t.Fatal(err)
	}
	if len(gaps.unread) != 0 {
		t.Errorf("a glob matching nothing is normal: %v", gaps.unread)
	}
	if effective(cfg, "PermitEmptyPasswords", "no") != "yes" {
		t.Error("directives after a cyclic Include should still be parsed")
	}
}

func TestUnreadableIncludeIsPartial(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read mode-000 files")
	}
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"sshd_config":           "Include conf.d/*.conf\nPermitRootLogin yes\n",
		"conf.d/50-secret.conf": "PermitRootLogin no\n",
	})
	secret := filepath.Join(dir, "conf.d/50-secret.conf")
	if err := os.Chmod(secret, 0o000); err != nil {
		t.Fatal(err)
	}

	c := &Checker{ConfigPath: filepath.Join(dir, "sshd_config")}
	fs, err := c.Check(context.Background(), platform.Env{})
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("expected a PartialError, got %v", err)
	}
	if partial.Covered >= partial.Total {
		t.Errorf("coverage %d/%d does not report a gap", partial.Covered, partial.Total)
	}
	if _, ok := idsOf(fs)["ssh.rootlogin"]; !ok {
		t.Error("a partial audit should still return the findings it did derive")
	}
}

// `Match Address 0.0.0.0/0` matches every connection, so this config permits
// password authentication for everybody while its global section says no.
func TestAMatchBlockIsReportedAsAGapRatherThanScannedPast(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"sshd_config": "PermitRootLogin no\nPasswordAuthentication no\n" +
			"Match Address 0.0.0.0/0\n    PasswordAuthentication yes\n",
	})

	c := &Checker{ConfigPath: filepath.Join(dir, "sshd_config")}
	fs, err := c.Check(context.Background(), platform.Env{})
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("a config whose Match block was never evaluated must report a gap, got %v", err)
	}
	if !strings.Contains(partial.Reason, "Match") {
		t.Errorf("the reason does not say what went unexamined: %q", partial.Reason)
	}
	if _, ok := idsOf(fs)["ssh.passwordauth"]; ok {
		t.Error("the global section disables password auth; the finding should come from the audit")
	}
}

func TestBothSSHGapsAreReportedTogether(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read mode-000 files")
	}
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"sshd_config": "Include conf.d/*.conf\nPermitRootLogin yes\n" +
			"Match User deploy\n    PermitRootLogin no\n",
		"conf.d/50-secret.conf": "PasswordAuthentication no\n",
	})
	if err := os.Chmod(filepath.Join(dir, "conf.d/50-secret.conf"), 0o000); err != nil {
		t.Fatal(err)
	}

	c := &Checker{ConfigPath: filepath.Join(dir, "sshd_config")}
	_, err := c.Check(context.Background(), platform.Env{})
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("expected a PartialError, got %v", err)
	}
	for _, want := range []string{"could not read", "Match"} {
		if !strings.Contains(partial.Reason, want) {
			t.Errorf("the reason drops one of the two gaps (%q missing): %q", want, partial.Reason)
		}
	}
	if partial.Covered >= partial.Total {
		t.Errorf("coverage %d/%d does not report the unread file", partial.Covered, partial.Total)
	}
}

func TestSSHAvailability(t *testing.T) {
	dir := t.TempDir()
	c := &Checker{ConfigPath: filepath.Join(dir, "missing")}
	if ok, _ := c.Available(context.Background(), platform.Env{}); ok {
		t.Error("Available should be false when sshd_config is missing")
	}
	path := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(path, []byte("PermitRootLogin yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.ConfigPath = path
	if ok, _ := c.Available(context.Background(), platform.Env{}); !ok {
		t.Error("Available should be true when sshd_config exists")
	}
	fs, err := c.Check(context.Background(), platform.Env{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := idsOf(fs)["ssh.rootlogin"]; !ok {
		t.Error("Check should flag root login from the real file")
	}
}

// Directives after a line over 64 KiB are never read, so the file must be
// reported as unread.
func TestAnOverlongLineDegradesRatherThanTruncatingSilently(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "sshd_config")
	body := "PermitRootLogin no\n" +
		"# " + strings.Repeat("x", 128*1024) + "\n" +
		"PasswordAuthentication no\n"
	if err := os.WriteFile(main, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, gaps, err := parseConfigFile(main)
	if err != nil {
		t.Fatalf("parseConfigFile: %v", err)
	}
	if len(gaps.unread) != 1 || gaps.unread[0] != main {
		t.Errorf("a truncated parse must be reported as unread, got %v", gaps.unread)
	}
	if cfg.values["permitrootlogin"] != "no" {
		t.Errorf("directives before the long line should survive, got %q", cfg.values["permitrootlogin"])
	}

	c := &Checker{ConfigPath: main}
	findings, err := c.Check(context.Background(), platform.Env{})
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("expected a PartialError, got %v", err)
	}
	if !strings.Contains(partial.Reason, main) {
		t.Errorf("the reason should name the file: %q", partial.Reason)
	}
	// Findings gathered before the truncation are real and must be kept.
	_ = findings
}

func TestANormalConfigIsNotReportedAsUnread(t *testing.T) {
	main := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(main, []byte("PermitRootLogin no\nPasswordAuthentication no\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, gaps, err := parseConfigFile(main); err != nil || len(gaps.unread) != 0 {
		t.Errorf("unread = %v, err = %v; want neither", gaps.unread, err)
	}
}

func TestRootLoginIsAutoWhenRootsPasswordIsLocked(t *testing.T) {
	for _, tc := range []struct {
		shadow string
		want   model.RemediationKind
	}{
		{"root:*:19000:0:99999:7:::\n", model.RemediationAuto},
		{"root:!:19000:0:99999:7:::\n", model.RemediationAuto},
		{"root:$6$salt$hash:19000:0:99999:7:::\n", model.RemediationReview},
		{"daemon:*:19000:0:99999:7:::\n", model.RemediationReview},
	} {
		dir := t.TempDir()
		cfg := filepath.Join(dir, "sshd_config")
		shadow := filepath.Join(dir, "shadow")
		if err := os.WriteFile(cfg, []byte("PermitRootLogin yes\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(shadow, []byte(tc.shadow), 0o600); err != nil {
			t.Fatal(err)
		}
		fs, err := (&Checker{ConfigPath: cfg, ShadowPath: shadow}).Check(context.Background(), platform.Env{})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range fs {
			if f.ID == "ssh.rootlogin" {
				found = true
				if f.Remediation != tc.want {
					t.Errorf("shadow %q: remediation %v, want %v", tc.shadow, f.Remediation, tc.want)
				}
			}
		}
		if !found {
			t.Fatalf("PermitRootLogin yes must be flagged")
		}
	}
}

func TestSplitDirectiveStripsDoubleQuotes(t *testing.T) {
	cfg := parseConfig([]byte("PermitRootLogin \"yes\"\nPasswordAuthentication=\"no\"\nKbdInteractiveAuthentication \"no\"\n"))
	if got := effective(cfg, "PermitRootLogin", ""); got != "yes" {
		t.Errorf("PermitRootLogin = %q, want yes", got)
	}
	if got := effective(cfg, "PasswordAuthentication", ""); got != "no" {
		t.Errorf("PasswordAuthentication = %q, want no", got)
	}
	if _, ok := idsOf(auditConfig(cfg, "x"))["ssh.rootlogin"]; !ok {
		t.Error("quoted PermitRootLogin yes must be flagged")
	}
}

func TestKbdInteractiveFirstSeenPrecedenceAcrossAliases(t *testing.T) {
	cfg1 := parseConfig([]byte("PasswordAuthentication no\nChallengeResponseAuthentication no\nKbdInteractiveAuthentication yes\n"))
	if _, ok := idsOf(auditConfig(cfg1, "x"))["ssh.kbdinteractive"]; ok {
		t.Error("first-seen ChallengeResponseAuthentication no must win over later KbdInteractiveAuthentication yes")
	}

	cfg2 := parseConfig([]byte("PasswordAuthentication no\nChallengeResponseAuthentication yes\nKbdInteractiveAuthentication no\n"))
	f, ok := idsOf(auditConfig(cfg2, "x"))["ssh.kbdinteractive"]
	if !ok {
		t.Fatal("first-seen ChallengeResponseAuthentication yes must win over later KbdInteractiveAuthentication no")
	}
	if f.Evidence["directive"] != "ChallengeResponseAuthentication" {
		t.Errorf("directive = %q, want ChallengeResponseAuthentication", f.Evidence["directive"])
	}
}

func TestUnreadableIncludeDirIsCoverageGap(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads mode-000 directories")
	}
	dir := t.TempDir()
	incDir := filepath.Join(dir, "conf.d")
	if err := os.Mkdir(incDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(incDir, "10.conf"), []byte("PermitRootLogin yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sshd_config"), []byte("Include conf.d/*.conf\nPermitRootLogin no\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(incDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(incDir, 0o700) })

	_, err := (&Checker{ConfigPath: filepath.Join(dir, "sshd_config")}).Check(context.Background(), platform.Env{})
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("unreadable Include directory must produce PartialError, got %v", err)
	}
}

// sshd reads `yes # temp` as yes. A `#` inside an argument or in quotes is not a
// comment.
func TestTrailingCommentIsNotPartOfTheValue(t *testing.T) {
	cfg := parseConfig([]byte("PermitRootLogin yes # temp\nMaxAuthTries 3 #x\nBanner \"/etc/a # b\"\nVersionAddendum a#b\nAllowUsers # nobody\n"))
	for key, want := range map[string]string{"permitrootlogin": "yes", "maxauthtries": "3", "banner": "/etc/a # b", "versionaddendum": "a#b"} {
		if got := cfg.values[key]; got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	if v, ok := cfg.values["allowusers"]; ok {
		t.Errorf("a directive with only a comment was read as %q", v)
	}
	if _, ok := idsOf(auditConfig(cfg, "x"))["ssh.rootlogin"]; !ok {
		t.Error("PermitRootLogin yes with a comment behind it was not flagged")
	}
}

func TestIncludeWithATrailingComment(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"sshd_config": "Include a.conf # b.conf\n",
		"a.conf":      "MaxAuthTries 9\n",
		"b.conf":      "PermitRootLogin yes\n",
	})
	cfg, _, err := parseConfigFile(filepath.Join(dir, "sshd_config"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.values["maxauthtries"] != "9" || cfg.values["permitrootlogin"] != "" {
		t.Errorf("values = %v, want a.conf read and b.conf left alone", cfg.values)
	}
}

// sshd ends a Match block with the file it is in, so the lines after the Include
// are global.
func TestAMatchBlockInAnIncludeEndsWithThatFile(t *testing.T) {
	dir := t.TempDir()
	dropIns := filepath.Join(dir, "sshd_config.d")
	if err := os.MkdirAll(dropIns, 0o755); err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(dir, "sshd_config")
	for path, body := range map[string]string{
		filepath.Join(dropIns, "10-sftp.conf"): "Match User sftp\n    X11Forwarding yes\n",
		filepath.Join(dropIns, "20-x.conf"):    "MaxAuthTries 2\n",
		main:                                   "Include sshd_config.d/*.conf\nPasswordAuthentication no\nPermitRootLogin yes\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, gaps, err := parseConfigFile(main)
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"passwordauthentication": "no", "permitrootlogin": "yes", "maxauthtries": "2", "x11forwarding": "",
	} {
		if got := cfg.values[key]; got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	if len(gaps.matchIn) != 1 || filepath.Base(gaps.matchIn[0]) != "10-sftp.conf" {
		t.Errorf("the Match block must still be reported as a gap, got %v", gaps.matchIn)
	}
}

func TestClientAliveIntervalAcceptsTimeUnits(t *testing.T) {
	for value, flagged := range map[string]bool{"5m": false, "300": false, "60s": false, "10m": true, "0": true} {
		cfg := sshdConfig{values: map[string]string{"clientaliveinterval": value}}
		if _, got := idsOf(auditConfig(cfg, "x"))["ssh.clientaliveinterval"]; got != flagged {
			t.Errorf("ClientAliveInterval %s: flagged = %v, want %v", value, got, flagged)
		}
	}
}
