package agent

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// These paths are inside other people's home directories and are read as root, so
// an account can arrange its own home to attack the scan.

// Following the link would produce an Auto chmod finding about /etc/passwd, and
// `fix --all` would break logins for the whole host.
func TestSymlinkedConfigProducesNoModeFinding(t *testing.T) {
	h := newHost(t, "mallory")
	victim := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(victim, []byte("root:x:0:0::/root:/bin/bash\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(h.homes["mallory"], ".openclaw", "openclaw.json")
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}

	fs, _ := h.checker().Check(context.Background(), envListening(""))
	for _, f := range fs {
		if f.ID == "agent.config-perms" || f.ID == "agent.secret-exposed" {
			t.Fatalf("a symlinked config produced %s with evidence %v; "+
				"root would chmod %s on the strength of it", f.ID, f.Evidence, victim)
		}
	}
	if fi, _ := os.Stat(victim); fi.Mode().Perm() != 0o644 {
		t.Errorf("the checker changed the link target's mode to %#o", fi.Mode().Perm())
	}
}

func TestSymlinkedSecretFileProducesNoFinding(t *testing.T) {
	h := newHost(t, "mallory")
	victim := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(victim, []byte("API_KEY=sk-not-really-a-key-but-literal\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(h.homes["mallory"], ".hermes", ".env")
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}

	fs, _ := h.checker().Check(context.Background(), envListening(""))
	for _, f := range fs {
		if f.ID == "agent.secret-exposed" {
			t.Fatalf("a symlinked secret file produced %s: %v", f.ID, f.Evidence)
		}
	}
}

// Opening a FIFO blocks until a writer appears, and a file read has no timeout.
func TestFIFOConfigDoesNotHangTheScan(t *testing.T) {
	h := newHost(t, "mallory")
	p := filepath.Join(h.homes["mallory"], ".openclaw", "openclaw.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}

	done := make(chan struct{})
	go func() {
		_, _ = h.checker().Check(context.Background(), envListening(""))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Check blocked on a FIFO left where a config file should be")
	}
}

func TestUnboundedDeviceConfigIsBounded(t *testing.T) {
	if _, err := os.Stat("/dev/zero"); err != nil {
		t.Skip("no /dev/zero")
	}
	h := newHost(t, "mallory")
	p := filepath.Join(h.homes["mallory"], ".openclaw", "openclaw.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/zero", p); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		_, _ = h.checker().Check(context.Background(), envListening(""))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Check did not bound a read of /dev/zero")
	}
}

func TestARealConfigIsStillRead(t *testing.T) {
	h := newHost(t, "alice")
	h.write("alice", ".openclaw/openclaw.json", cleanOpenClaw, 0o644)

	fs, err := h.checker().Check(context.Background(), envListening(""))
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if _, ok := findByID(fs, "agent.config-perms"); !ok {
		t.Error("a world-readable config must still be reported")
	}
}
