package backup

import (
	"context"
	"os"
	"path/filepath"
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
