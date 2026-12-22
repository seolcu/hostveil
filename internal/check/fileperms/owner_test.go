package fileperms

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// ownerFixture builds a checker over one file. wrongOwner makes the checker expect
// an owner the file does not have, so the result is the same for root and an
// unprivileged user.
func ownerFixture(t *testing.T, mode os.FileMode, wrongOwner bool) (*Checker, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(path, []byte("root:!:20000:0:99999:7:::\n"), mode); err != nil {
		t.Fatal(err)
	}
	// WriteFile's perm is masked by umask.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	want := os.Geteuid()
	if wrongOwner {
		want++ // an account the file certainly does not belong to
	}
	return &Checker{OwnerUID: want, Rules: []Rule{{
		Path: path, MaxMode: 0o640, Sev: model.SeverityHigh, ID: "fileperms.shadow",
		Title: "t", Desc: "d",
	}}}, path
}

func runOwner(t *testing.T, c *Checker) []model.Finding {
	t.Helper()
	fs, err := c.Check(context.Background(), platform.Env{})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func hasFinding(fs []model.Finding, id string) bool {
	for _, f := range fs {
		if f.ID == id {
			return true
		}
	}
	return false
}

func TestOwnershipIsCheckedIndependentlyOfMode(t *testing.T) {
	for name, wrong := range map[string]bool{"correctly owned": false, "wrongly owned": true} {
		t.Run(name, func(t *testing.T) {
			c, _ := ownerFixture(t, 0o600, wrong)
			fs := runOwner(t, c)

			// The mode is fine in both cases.
			if hasFinding(fs, "fileperms.shadow") {
				t.Errorf("a 0600 file was flagged for its mode: %v", fs)
			}
			if got := hasFinding(fs, ownerFindingID); got != wrong {
				t.Errorf("owner finding fired = %v, want %v", got, wrong)
			}
		})
	}
}

func TestModeAndOwnerAreSeparateFindings(t *testing.T) {
	c, _ := ownerFixture(t, 0o666, true)
	fs := runOwner(t, c)

	for _, id := range []string{"fileperms.shadow", ownerFindingID} {
		if !hasFinding(fs, id) {
			t.Errorf("%s did not fire on a file that is both loose and wrongly owned: %v", id, fs)
		}
	}
}

func TestOwnerFindingIsActionable(t *testing.T) {
	c, path := ownerFixture(t, 0o600, true)
	var owner model.Finding
	for _, f := range runOwner(t, c) {
		if f.ID == ownerFindingID {
			owner = f
		}
	}
	if owner.ID == "" {
		t.Fatal("no owner finding")
	}
	if err := owner.Validate(); err != nil {
		t.Fatalf("invalid finding: %v", err)
	}
	if !strings.Contains(owner.Evidence["files"], path) {
		t.Errorf("the evidence does not name the file: %q", owner.Evidence["files"])
	}
	if !strings.Contains(owner.HowToFix, "chown root "+path) {
		t.Errorf("the how-to-fix does not carry a runnable command: %q", owner.HowToFix)
	}
	if !strings.Contains(owner.HowToFix, "group") {
		t.Errorf("the how-to-fix does not mention the group, which differs by distribution: %q", owner.HowToFix)
	}
	if owner.Remediation != model.RemediationReview {
		t.Errorf("remediation = %v, want Review", owner.Remediation)
	}
	if owner.Evidence["owner-paths"] != path {
		t.Errorf("owner-paths = %q, want %q", owner.Evidence["owner-paths"], path)
	}
}

func TestAMissingFileHasNoOwner(t *testing.T) {
	c := &Checker{OwnerUID: os.Geteuid() + 1, Rules: []Rule{{
		Path: filepath.Join(t.TempDir(), "absent"), MaxMode: 0o600,
		Sev: model.SeverityHigh, ID: "fileperms.shadow", Title: "t", Desc: "d",
	}}}
	if fs := runOwner(t, c); len(fs) != 0 {
		t.Errorf("a missing file produced %v", fs)
	}
}
