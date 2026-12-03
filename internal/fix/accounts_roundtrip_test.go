package fix_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	accountscheck "github.com/seolcu/hostveil/internal/check/accounts"
	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/model"
)

// Six of accounts' findings edit a file the checker reads back directly
// (login.defs, limits.conf, the two banners), which makes them roundtrip
// candidates the same way ssh's are. accounts.emptypassword is excluded: its
// registered fix is `passwd -l` (ActionExec), which applyFirstAlternative
// already refuses.
//
// One fixture trips all six at once, mirroring sshdBad's design: it is what
// proves fixing one does not disturb the other five.
func accountsRoundTripCases() []roundTrip {
	setup := func(t *testing.T, dir string) check.Checker {
		t.Helper()
		loginDefs := filepath.Join(dir, "login.defs")
		limits := filepath.Join(dir, "limits.conf")
		issue := filepath.Join(dir, "issue")
		issueNet := filepath.Join(dir, "issue.net")
		passwd := filepath.Join(dir, "passwd")
		shadow := filepath.Join(dir, "shadow")

		writeFixture(t, loginDefs, "SHA_CRYPT_MIN_ROUNDS 1000\nSHA_CRYPT_MAX_ROUNDS 1000\nUMASK 022\nPASS_MIN_DAYS 0\nPASS_MAX_DAYS 99999\n")
		writeFixture(t, limits, "# no core-dump limit set\n")
		writeFixture(t, issue, "Welcome\n")
		writeFixture(t, issueNet, "Welcome\n")
		// A minimal, well-formed passwd/shadow pair with no login accounts, so
		// accounts.uid0/duplicate-uid/emptypassword/sudo-nopasswd never fire
		// and the six IDs under test are the only findings in play.
		writeFixture(t, passwd, "root:x:0:0:root:/root:/bin/bash\n")
		writeFixture(t, shadow, "root:!:19000:0:99999:7:::\n")

		return &accountscheck.Checker{
			PasswdPath:    passwd,
			ShadowPath:    shadow,
			LoginDefsPath: loginDefs,
			LimitsPath:    limits,
			IssuePath:     issue,
			IssueNetPath:  issueNet,
		}
	}
	ids := []string{
		"accounts.password-rounds", "accounts.default-umask", "accounts.password-aging",
		"accounts.core-dumps", "accounts.local-banner", "accounts.remote-banner",
	}
	out := make([]roundTrip, 0, len(ids))
	for _, id := range ids {
		out = append(out, roundTrip{want: id, setup: setup})
	}
	return out
}

func TestEveryAccountsFixActuallyClearsTheFindingItClaimsToFix(t *testing.T) {
	for _, tc := range accountsRoundTripCases() {
		t.Run(tc.want, func(t *testing.T) {
			dir := t.TempDir()
			checker := tc.setup(t, dir)

			before := runChecker(t, checker)
			f, ok := before[tc.want]
			if !ok {
				t.Fatalf("the checker did not flag %s on a host built to trip it; it found %v",
					tc.want, keysOf(before))
			}

			in, out := applyFirstAlternative(t, f)
			after := runChecker(t, checker)
			if _, still := after[tc.want]; still {
				t.Errorf("%s survived its own fix.\n--- before ---\n%s\n--- after ---\n%s",
					tc.want, in, out)
			}
		})
	}
}

func TestAnAccountsFixClearsItsOwnFindingAndNoOther(t *testing.T) {
	for _, tc := range accountsRoundTripCases() {
		t.Run(tc.want, func(t *testing.T) {
			dir := t.TempDir()
			checker := tc.setup(t, dir)

			before := runChecker(t, checker)
			f, ok := before[tc.want]
			if !ok {
				t.Fatalf("the checker did not flag %s", tc.want)
			}
			applyFirstAlternative(t, f)
			after := runChecker(t, checker)

			for id := range before {
				if id == tc.want {
					continue
				}
				if _, ok := after[id]; !ok {
					t.Errorf("fixing %s also cleared %s, which it does not claim to fix", tc.want, id)
				}
			}
			for id := range after {
				if _, ok := before[id]; ok {
					continue
				}
				t.Errorf("fixing %s introduced %s, which was not there before", tc.want, id)
			}
		})
	}
}

func writeFixture(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoginDefsPreservesDocCommentsAndAvoidsDuplicates(t *testing.T) {
	src := strings.Join([]string{
		"#\tPASS_MAX_DAYS\tMaximum number of days a password may be used.",
		"#\tPASS_MIN_DAYS\tMinimum number of days allowed between password changes.",
		"#",
		"PASS_MAX_DAYS\t99999",
		"PASS_MIN_DAYS\t0",
		"",
	}, "\n")
	f := model.NewFinding("accounts.password-aging", "t", model.SeverityMedium, model.SourceAccounts, model.RemediationAuto,
		model.WithEvidence("config", "/etc/login.defs"))
	fx, ok, err := fix.Default().Build(f)
	if err != nil || !ok {
		t.Fatalf("Build: ok=%v err=%v", ok, err)
	}
	outBytes, err := fx.Actions[0].Transform([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	out := string(outBytes)
	if !strings.Contains(out, "#\tPASS_MAX_DAYS\tMaximum number of days a password may be used.") {
		t.Errorf("documentation comment was rewritten:\n%s", out)
	}
	if strings.Count(out, "\nPASS_MAX_DAYS ") != 1 {
		t.Errorf("expected exactly one active PASS_MAX_DAYS directive:\n%s", out)
	}
	if strings.Count(out, "\nPASS_MIN_DAYS ") != 1 {
		t.Errorf("expected exactly one active PASS_MIN_DAYS directive:\n%s", out)
	}

	// Commented numeric default is uncommented when no active directive exists,
	// while a doc-only comment leaves the comment intact and appends at EOF.
	src2 := "# SHA_CRYPT_MIN_ROUNDS sets the minimum rounds for SHA.\n# SHA_CRYPT_MIN_ROUNDS 1000\n# SHA_CRYPT_MAX_ROUNDS sets the maximum rounds.\n"
	f2 := model.NewFinding("accounts.password-rounds", "t", model.SeverityLow, model.SourceAccounts, model.RemediationAuto,
		model.WithEvidence("config", "/etc/login.defs"))
	fx2, ok, err := fix.Default().Build(f2)
	if err != nil || !ok {
		t.Fatalf("Build rounds: ok=%v err=%v", ok, err)
	}
	out2Bytes, err := fx2.Actions[0].Transform([]byte(src2))
	if err != nil {
		t.Fatal(err)
	}
	out2 := string(out2Bytes)
	if !strings.Contains(out2, "# SHA_CRYPT_MIN_ROUNDS sets the minimum rounds for SHA.") {
		t.Errorf("min doc comment was lost:\n%s", out2)
	}
	if !strings.Contains(out2, "# SHA_CRYPT_MAX_ROUNDS sets the maximum rounds.") {
		t.Errorf("max doc comment was lost:\n%s", out2)
	}
	if !strings.Contains(out2, "\nSHA_CRYPT_MIN_ROUNDS 5000\n") || !strings.Contains(out2, "\nSHA_CRYPT_MAX_ROUNDS 10000\n") {
		t.Errorf("expected updated active round settings:\n%s", out2)
	}
}
