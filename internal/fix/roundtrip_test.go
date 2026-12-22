package fix_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/check/checktest"
	sshcheck "github.com/seolcu/hostveil/internal/check/ssh"
	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// These tests take a host the real checker flags, apply the real registered fix,
// and hand the result back to the same checker. They catch a fix that edits the
// wrong key, the wrong file or nothing. They cannot catch a checker that reads the
// wrong artifact, because the same checker judges both ends.

type roundTrip struct {
	want  string
	setup func(t *testing.T, dir string) check.Checker
	// unlocks names findings this fix is expected to reveal, with the reason.
	unlocks map[string]string
}

// sshdBad trips six rules at once, so a fix that clears a neighbour shows.
const sshdBad = `PermitRootLogin yes
PasswordAuthentication yes
PermitEmptyPasswords yes
MaxAuthTries 10
X11Forwarding yes
LoginGraceTime 300
`

func sshRoundTripCases() []roundTrip {
	setup := func(t *testing.T, dir string) check.Checker {
		t.Helper()
		path := filepath.Join(dir, "sshd_config")
		if err := os.WriteFile(path, []byte(sshdBad), 0o600); err != nil {
			t.Fatal(err)
		}
		return &sshcheck.Checker{ConfigPath: path}
	}
	unlocks := map[string]map[string]string{
		// The ssh checker reports keyboard-interactive only once
		// PasswordAuthentication is off.
		"ssh.passwordauth": {"ssh.kbdinteractive": "PasswordAuthentication no is what makes keyboard-interactive the remaining password path"},
	}
	ids := []string{
		"ssh.emptypasswords", "ssh.maxauthtries", "ssh.x11forwarding",
		"ssh.logingracetime", "ssh.passwordauth", "ssh.rootlogin",
	}
	out := make([]roundTrip, 0, len(ids))
	for _, id := range ids {
		out = append(out, roundTrip{want: id, setup: setup, unlocks: unlocks[id]})
	}
	return out
}

// TestAFixClearsItsOwnFindingAndNoOther also requires that no other finding
// disappears, because a transform that emptied the file would clear its own too.
func TestAFixClearsItsOwnFindingAndNoOther(t *testing.T) {
	for _, tc := range slices.Concat(sshRoundTripCases(), accountsRoundTripCases(), agentRoundTripCases(), portsRoundTripCases()) {
		t.Run(tc.want, func(t *testing.T) {
			checker := tc.setup(t, t.TempDir())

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
				if why, expected := tc.unlocks[id]; expected {
					t.Logf("fixing %s revealed %s, as intended: %s", tc.want, id, why)
					continue
				}
				t.Errorf("fixing %s introduced %s, which is not in its unlocks list", tc.want, id)
			}
			for id, why := range tc.unlocks {
				if _, ok := after[id]; !ok {
					t.Errorf("fixing %s no longer reveals %s (%s); the entry has gone stale", tc.want, id, why)
				}
			}
		})
	}
}

// firstAction builds the registered fix for f and returns its first action.
func firstAction(t *testing.T, f model.Finding) fix.Action {
	t.Helper()
	fx, ok, err := fix.Default().Build(f)
	if err != nil {
		t.Fatalf("building the fix for %s: %v", f.ID, err)
	}
	if !ok {
		t.Fatalf("no fix is registered for %s", f.ID)
	}
	if len(fx.Actions) == 0 {
		t.Fatalf("the fix for %s has no actions", f.ID)
	}
	return fx.Actions[0]
}

// applyFirstAlternative runs the first action's transform over the file it names,
// writes the result back, and returns the bytes before and after. The first is the
// one a batch applies.
func applyFirstAlternative(t *testing.T, f model.Finding) (before, after []byte) {
	t.Helper()
	a := firstAction(t, f)
	if a.Transform == nil {
		t.Fatalf("%s's first action is not a file edit, so this loop cannot close over it", f.ID)
	}

	before, err := os.ReadFile(a.Path)
	if err != nil {
		t.Fatalf("reading %s: %v", a.Path, err)
	}
	after, err = a.Transform(before)
	if err != nil {
		t.Fatalf("%s's transform: %v", f.ID, err)
	}
	if string(after) == string(before) {
		t.Fatalf("%s's transform returned its input unchanged", f.ID)
	}
	if err := os.WriteFile(a.Path, after, 0o600); err != nil {
		t.Fatal(err)
	}
	return before, after
}

// applyFirstAlternativeMode is applyFirstAlternative for ActionMode.
func applyFirstAlternativeMode(t *testing.T, f model.Finding) {
	t.Helper()
	a := firstAction(t, f)
	if a.Kind != fix.ActionMode {
		t.Fatalf("%s's first action is not a mode change, so this loop cannot close over it", f.ID)
	}
	if len(a.Paths) == 0 {
		t.Fatalf("%s's mode action names no paths", f.ID)
	}
	for _, p := range a.Paths {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		want := a.Mode(fi.Mode())
		if want == fi.Mode() {
			t.Fatalf("%s's Mode returned its input unchanged for %s", f.ID, p)
		}
		if err := os.Chmod(p, want); err != nil {
			t.Fatal(err)
		}
	}
}

// runChecker runs c on a host with no listening sockets.
func runChecker(t *testing.T, c check.Checker) map[string]model.Finding {
	t.Helper()
	return runCheckerIn(t, c, checktest.New().Listeners("").Env())
}

func runCheckerIn(t *testing.T, c check.Checker, env platform.Env) map[string]model.Finding {
	t.Helper()
	if ok, why := c.Available(context.Background(), env); !ok {
		t.Fatalf("the checker is unavailable: %s", why)
	}
	fs, err := c.Check(context.Background(), env)
	// Partial coverage still carries findings.
	var pe *check.PartialError
	if err != nil && !errors.As(err, &pe) {
		t.Fatalf("the checker failed: %v", err)
	}
	out := map[string]model.Finding{}
	for _, f := range fs {
		out[f.ID] = f
	}
	return out
}

func keysOf(m map[string]model.Finding) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
