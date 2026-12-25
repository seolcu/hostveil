package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Ubuntu ships /etc/sysctl.d/99-sysctl.conf as a link to /etc/sysctl.conf, and
// nginx sites are links into sites-available. Renaming over the link would leave
// the file the operator edits behind, and a rollback would not restore the link.
func TestAnEditThroughASymlinkKeepsTheLink(t *testing.T) {
	r := &verifyRunner{accept: func(string) bool { return true }}
	e, target, f := verifySetup(t, r, "PasswordAuthentication no\n")
	link := filepath.Join(filepath.Dir(target), "enabled.conf")
	if err := os.Symlink(filepath.Base(target), link); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}
	f.Evidence["config"] = link

	p, err := e.PreviewFix(f)
	if err != nil {
		t.Fatal(err)
	}
	if p.Actions[0].Path != target {
		t.Errorf("the preview names %s, but the fix writes %s", p.Actions[0].Path, target)
	}

	check := func(step, want string) {
		t.Helper()
		if got, err := os.Readlink(link); err != nil || got != filepath.Base(target) {
			t.Errorf("after %s the link is gone: %q, %v", step, got, err)
		}
		if got, _ := os.ReadFile(target); string(got) != want {
			t.Errorf("after %s the linked file holds %q, want %q", step, got, want)
		}
	}
	out, err := e.ApplyFix(context.Background(), f, 0)
	if err != nil {
		t.Fatal(err)
	}
	check("the fix", "PermitRootLogin no\nPasswordAuthentication no\n")
	if _, err := e.Rollback(out.CheckpointID); err != nil {
		t.Fatal(err)
	}
	check("the rollback", "PermitRootLogin no\n")
}
