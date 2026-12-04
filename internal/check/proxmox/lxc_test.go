package proxmox

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

func TestAuditLXCPrivilegedAndWeakIsolation(t *testing.T) {
	root := t.TempDir()
	lxcDir := filepath.Join(root, "etc", "pve", "lxc")
	if err := os.MkdirAll(lxcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// 100.conf: privileged with nesting and unconfined AppArmor.
	if err := os.WriteFile(filepath.Join(lxcDir, "100.conf"), []byte("hostname: media\nfeatures: nesting=1\nlxc.apparmor.profile: unconfined\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 101.conf: unprivileged and clean.
	if err := os.WriteFile(filepath.Join(lxcDir, "101.conf"), []byte("hostname: dns\nunprivileged: 1\nfeatures: nesting=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	c := &Checker{Root: root}
	fs, gap := c.auditLXC()
	if gap != "" {
		t.Fatalf("unexpected gap: %s", gap)
	}
	got := map[string]model.Finding{}
	for _, f := range fs {
		got[f.ID+":"+f.Service] = f
	}
	if _, ok := got["proxmox.lxc-privileged:lxc/100 (media)"]; !ok {
		t.Errorf("expected proxmox.lxc-privileged for 100, got %v", fs)
	}
	if _, ok := got["proxmox.lxc-weak-isolation:lxc/100 (media)"]; !ok {
		t.Errorf("expected proxmox.lxc-weak-isolation for 100, got %v", fs)
	}
	if len(fs) != 2 {
		t.Errorf("unprivileged clean guest 101 must produce no findings; got %d: %v", len(fs), fs)
	}
}
