package accounts

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/check/checktest"
	"github.com/seolcu/hostveil/internal/model"
)

const aliceShadow = "root:$6$abc:19000:0:99999:7:::\nalice:$6$def:19000:0:99999:7:::\n"

func sudoChecker(t *testing.T) *Checker {
	t.Helper()
	return &Checker{
		PasswdPath: writeFile(t, "passwd", cleanPasswd),
		ShadowPath: writeFile(t, "shadow", aliceShadow),
	}
}

func TestPasswordlessSudoIsFound(t *testing.T) {
	c := sudoChecker(t)
	fs, err := c.Check(context.Background(), withSudo(map[string]string{
		"root":  rootMayRunAnything,
		"alice": "User alice may run the following commands on host:\n    (ALL : ALL) NOPASSWD: ALL\n",
	}))
	if err != nil {
		t.Fatalf("nothing went unexamined here: %v", err)
	}
	if !has(fs, "accounts.sudo-nopasswd") {
		t.Fatalf("expected accounts.sudo-nopasswd, got %v", fs)
	}
	for _, f := range fs {
		if f.ID != "accounts.sudo-nopasswd" {
			continue
		}
		if f.Severity != model.SeverityMedium {
			t.Errorf("severity = %v, want medium: holding the account is the price of "+
				"entry, which is exactly what medium means", f.Severity)
		}
		if f.Evidence["accounts"] != "alice" {
			t.Errorf("evidence should name who, got %v", f.Evidence)
		}
	}
}

// A NOPASSWD rule on a named command is ordinary administration.
func TestNarrowNopasswdRuleIsNotAFinding(t *testing.T) {
	c := sudoChecker(t)
	fs, err := c.Check(context.Background(), withSudo(map[string]string{
		"root":  rootMayRunAnything,
		"alice": "User alice may run the following commands on host:\n    (root) NOPASSWD: /usr/bin/systemctl restart backup.service\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if has(fs, "accounts.sudo-nopasswd") {
		t.Errorf("a NOPASSWD rule on one command is not passwordless root, got %v", fs)
	}
}

// NOPASSWD applies until a later PASSWD, so this line asks for a password
// before ALL.
func TestPasswdTagLaterInTheLineTurnsThePromptBackOn(t *testing.T) {
	c := sudoChecker(t)
	fs, err := c.Check(context.Background(), withSudo(map[string]string{
		"root":  rootMayRunAnything,
		"alice": "User alice may run the following commands on host:\n    (ALL) NOPASSWD: /bin/ls, PASSWD: ALL\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if has(fs, "accounts.sudo-nopasswd") {
		t.Errorf("PASSWD: ALL restores the prompt for ALL; this host asks for a password, got %v", fs)
	}
}

func TestStackedTagsStillReachTheCommand(t *testing.T) {
	c := sudoChecker(t)
	fs, err := c.Check(context.Background(), withSudo(map[string]string{
		"root":  rootMayRunAnything,
		"alice": "User alice may run the following commands on host:\n    (ALL : ALL) NOPASSWD: SETENV: ALL\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !has(fs, "accounts.sudo-nopasswd") {
		t.Errorf("NOPASSWD: SETENV: ALL is unrestricted passwordless root, got %v", fs)
	}
}

// The privilege lines below Defaults !authenticate carry no tag.
func TestGlobalNoAuthenticateIsFound(t *testing.T) {
	c := sudoChecker(t)
	fs, err := c.Check(context.Background(), withSudo(map[string]string{
		"root": rootMayRunAnything,
		"alice": "Matching Defaults entries for alice on host:\n    env_reset, !authenticate\n\n" +
			"User alice may run the following commands on host:\n    (ALL : ALL) ALL\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !has(fs, "accounts.sudo-nopasswd") {
		t.Errorf("Defaults !authenticate is passwordless sudo with no tag to read, got %v", fs)
	}
}

func TestRootIsNotReportedAsItsOwnRisk(t *testing.T) {
	c := sudoChecker(t)
	fs, err := c.Check(context.Background(), withSudo(map[string]string{
		"root":  "User root may run the following commands on host:\n    (ALL : ALL) NOPASSWD: ALL\n",
		"alice": "User alice may run the following commands on host:\n    (ALL) ALL\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if has(fs, "accounts.sudo-nopasswd") {
		t.Errorf("root's own NOPASSWD rule is not a finding, got %v", fs)
	}
}

// `sudo -l -U alice` fails the same way for an account with no rights and for a
// caller that is not root. The second must be reported as a gap.
func TestNonRootScanReportsAGapRatherThanAClean(t *testing.T) {
	c := sudoChecker(t)
	denied := checktest.New().
		Fail(errors.New("sudo: a password is required"), sudoListArgv("root")...).
		Fail(errors.New("sudo: a password is required"), sudoListArgv("alice")...).
		Env()

	fs, err := c.Check(context.Background(), denied)

	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("a scan that was refused the question must degrade the domain, got %v", err)
	}
	if !strings.Contains(partial.Reason, "without a password") {
		t.Errorf("the reason must name what went unchecked, got %q", partial.Reason)
	}
	if has(fs, "accounts.sudo-nopasswd") {
		t.Errorf("nothing was learned, so nothing may be claimed, got %v", fs)
	}
}

func TestAccountWithNoSudoRightsIsCleanNotDegraded(t *testing.T) {
	c := sudoChecker(t)
	env := checktest.New().
		Script(rootMayRunAnything, sudoListArgv("root")...).
		Fail(checktest.ExitStatus(1), sudoListArgv("alice")...).
		Env()

	fs, err := c.Check(context.Background(), env)
	if err != nil {
		t.Fatalf("the question was asked and answered; nothing is missing: %v", err)
	}
	if len(fs) != 0 {
		t.Errorf("no sudo rights is not a finding, got %v", fs)
	}
}

func TestNoSudoInstalledIsAnAnswerNotAGap(t *testing.T) {
	c := sudoChecker(t)
	fs, err := c.Check(context.Background(), noSudo())
	if err != nil {
		t.Fatalf("no sudo installed means no sudo rule; that is covered, got %v", err)
	}
	if len(fs) != 0 {
		t.Errorf("got %v", fs)
	}
}

func TestBothGapsAreReportedTogether(t *testing.T) {
	c := &Checker{
		PasswdPath: writeFile(t, "passwd", cleanPasswd),
		ShadowPath: writeFile(t, "shadow-missing", "") + ".nope",
	}
	denied := checktest.New().
		Fail(errors.New("sudo: a password is required"), sudoListArgv("root")...).
		Env()

	_, err := c.Check(context.Background(), denied)
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("want a PartialError, got %v", err)
	}
	for _, want := range []string{"empty password", "without a password"} {
		if !strings.Contains(partial.Reason, want) {
			t.Errorf("the reason keeps one gap and drops the other; %q is missing from %q", want, partial.Reason)
		}
	}
	if partial.Covered != 1 || partial.Total != 3 {
		t.Errorf("coverage = %d/%d, want 1/3; the counters have to say how much went "+
			"unexamined", partial.Covered, partial.Total)
	}
}

func TestNonLoginAccountsAreNotAsked(t *testing.T) {
	c := sudoChecker(t)
	// Only root and alice are scripted, so asking about daemon would return no
	// finding and pass the length check. Hence the check on the name.
	fs, err := c.Check(context.Background(), withSudo(map[string]string{
		"root":   rootMayRunAnything,
		"alice":  "User alice may run the following commands on host:\n    (ALL) ALL\n",
		"daemon": "User daemon may run the following commands on host:\n    (ALL : ALL) NOPASSWD: ALL\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if has(fs, "accounts.sudo-nopasswd") {
		t.Errorf("a nologin account's sudo rule is not a login risk, got %v", fs)
	}
}

func TestRunasSpecFiltering(t *testing.T) {
	cases := []struct {
		line string
		want bool
	}{
		{"(ALL : ALL) NOPASSWD: ALL", true},
		{"(root) NOPASSWD: ALL", true},
		{"(#0) NOPASSWD: ALL", true},
		{"() NOPASSWD: ALL", true},
		{"(www-data) NOPASSWD: ALL", false},
		{"(postgres : postgres) NOPASSWD: ALL", false},
		{"(ALL, !root) NOPASSWD: ALL", false},
		{"(ALL, !#0) NOPASSWD: ALL", false},
		{"(: root) NOPASSWD: ALL", false},
	}
	for _, tc := range cases {
		out := "User alice may run the following commands on host:\n    " + tc.line + "\n"
		if got := grantsPasswordlessRoot(out); got != tc.want {
			t.Errorf("grantsPasswordlessRoot(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}
}

func TestASudoThatDoesNotAnswerIsAGap(t *testing.T) {
	env := checktest.New().
		Script(rootMayRunAnything, sudoListArgv("root")...).
		Fail(errors.New("sudo did not respond within 30s"), sudoListArgv("alice")...).
		Env()
	_, err := sudoChecker(t).Check(context.Background(), env)
	checktest.WantGap(t, err, "sudo did not answer", "alice")
}
