package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check/checktest"
	"github.com/seolcu/hostveil/internal/model"
)

func TestNoneConfiguredFlaggedWhenNoBackupPresent(t *testing.T) {
	c := &Checker{Root: t.TempDir()}
	env := checktest.New().Without(backupBinaries...).Env()

	fs, err := c.Check(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID != "backup.none-configured" {
		t.Fatalf("expected backup.none-configured, got %v", fs)
	}
}

func TestResticInstalledClearsNoneConfiguredAndChecksPerms(t *testing.T) {
	root := t.TempDir()
	resticDir := filepath.Join(root, "etc", "restic")
	if err := os.MkdirAll(resticDir, 0o755); err != nil {
		t.Fatal(err)
	}
	credFile := filepath.Join(resticDir, "env")
	if err := os.WriteFile(credFile, []byte("RESTIC_PASSWORD=secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	c := &Checker{Root: root}
	env := checktest.New().Only("restic").Env()

	fs, err := c.Check(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID != "backup.credentials-exposed" {
		t.Fatalf("expected backup.credentials-exposed only, got %v", fs)
	}
	if fs[0].Severity != model.SeverityHigh || fs[0].Remediation != model.RemediationAuto {
		t.Errorf("unexpected finding shape: %+v", fs[0])
	}
}

func TestAHomeThatCannotBeReadIsNotAMissingBackup(t *testing.T) {
	root := t.TempDir()
	checktest.Unreadable(t, filepath.Join(root, "root"))
	checktest.Unreadable(t, filepath.Join(root, "home", "bob"))

	fs, err := (&Checker{Root: root}).Check(context.Background(), checktest.New().Without(backupBinaries...).Env())
	if len(fs) != 0 {
		t.Errorf("a backup may be configured in the unread homes, got %v", fs)
	}
	checktest.WantGap(t, err, filepath.Join(root, "root"), filepath.Join(root, "home", "bob"))
	if n := strings.Count(err.Error(), "home/bob"); n != 1 {
		t.Errorf("bob's home is named %d times in %q", n, err)
	}

	// Credentials in those homes went unseen with a backup tool installed too.
	_, err = (&Checker{Root: root}).Check(context.Background(), checktest.New().Only("restic").Env())
	checktest.WantGap(t, err, "bob")
}
