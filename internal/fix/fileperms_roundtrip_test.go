package fix_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	filepermscheck "github.com/seolcu/hostveil/internal/check/fileperms"
	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/model"
)

// filepermsRoundTripIDs mirrors registerFilePerms' IDs;
// TestFilepermsRoundTripCoversEveryRegisteredID holds the two together. The
// glob-backed rules get a plain single path here.
func filepermsRoundTripIDs() []string {
	return []string{
		"fileperms.shadow", "fileperms.passwd", "fileperms.group",
		"fileperms.sshd-config", "fileperms.hostkey", "fileperms.gshadow",
		"fileperms.sudoers", "fileperms.sudoers-dropins", "fileperms.cron",
		"fileperms.systemd-units", "fileperms.docker-config", "fileperms.grub-config",
		"fileperms.grub2-config", "fileperms.at-allow", "fileperms.at-deny",
		"fileperms.cron-allow", "fileperms.cron-deny", "fileperms.crontab",
		"fileperms.crontab-readable", "fileperms.passwd-backup", "fileperms.compiler",
	}
}

func TestFilepermsRoundTripCoversEveryRegisteredID(t *testing.T) {
	registered := map[string]bool{}
	for _, p := range fix.Default().Patterns() {
		if strings.HasPrefix(p, "fileperms.") {
			registered[p] = true
		}
	}
	covered := map[string]bool{}
	for _, id := range filepermsRoundTripIDs() {
		covered[id] = true
	}
	// The owner rule is not a mode rule: it chowns to root, which an
	// unprivileged test cannot do. internal/history covers its rollback.
	delete(registered, "fileperms.owner")
	for id := range registered {
		if !covered[id] {
			t.Errorf("%s is registered but this file does not cover it; a rule was added without a fixture", id)
		}
	}
	for id := range covered {
		if !registered[id] {
			t.Errorf("%s is covered here but is not registered; this list has gone stale", id)
		}
	}
}

// Each case is a single-rule checker over one file at 0666, which has every r/w
// bit any MaxMode allows, so tighten must land on MaxMode from the production
// table.
func TestEveryFilePermsFixActuallyClearsTheFindingItClaimsToFix(t *testing.T) {
	maxModes := map[string]os.FileMode{}
	for _, r := range filepermscheck.DefaultRules() {
		maxModes[r.ID] = r.MaxMode
	}

	for _, id := range filepermsRoundTripIDs() {
		t.Run(id, func(t *testing.T) {
			maxMode, ok := maxModes[id]
			if !ok {
				t.Fatalf("%s is not in fileperms.DefaultRules()", id)
			}
			target := filepath.Join(t.TempDir(), "target")
			writeFixture(t, target, "x")
			if err := os.Chmod(target, 0o666); err != nil {
				t.Fatal(err)
			}
			checker := &filepermscheck.Checker{
				Rules: []filepermscheck.Rule{{
					Path: target, MaxMode: maxMode, Sev: model.SeverityMedium,
					ID: id, Title: "t", Desc: "d",
				}},
				OwnerUID: os.Getuid(),
			}

			before := runChecker(t, checker)
			f, ok := before[id]
			if !ok {
				t.Fatalf("the checker did not flag %s on a file chmod'd to 0666; it found %v", id, keysOf(before))
			}

			applyFirstAlternativeMode(t, f)
			after := runChecker(t, checker)
			if _, still := after[id]; still {
				fi, _ := os.Stat(target)
				t.Errorf("%s survived its own fix; file is now %#o, want %#o", id, fi.Mode().Perm(), maxMode)
			}
			if len(after) != 0 {
				t.Errorf("%s's fix left other findings standing on a single-rule checker: %v", id, keysOf(after))
			}
		})
	}
}
