package fix

import (
	"strings"
	"testing"
)

// Editing it would change SSH for the sessions the block selects and leave the
// global setting the finding is about as it was.
func TestDirectiveInsideAMatchBlockIsLeftAlone(t *testing.T) {
	in := []byte("PermitRootLogin no\n" +
		"\n" +
		"Match User deploy\n" +
		"    PasswordAuthentication yes\n")

	out := string(setSSHDDirective(in, "PasswordAuthentication", "no"))

	if strings.Contains(out, "Match User deploy\n    PasswordAuthentication no") {
		t.Error("the fix rewrote a directive inside a Match block: it changed " +
			"password auth for the deploy user and left the global default alone")
	}
	if !strings.Contains(out, "Match User deploy\n    PasswordAuthentication yes") {
		t.Errorf("the Match block was modified:\n%s", out)
	}
}

// The end of the file is inside the Match block, so a directive appended there
// would apply to one user only.
func TestAppendGoesAboveATrailingMatchBlock(t *testing.T) {
	in := []byte("PermitRootLogin no\n" +
		"\n" +
		"Match User deploy\n" +
		"    X11Forwarding yes\n")

	out := string(setSSHDDirective(in, "PasswordAuthentication", "no"))

	global := strings.Index(out, "PasswordAuthentication no")
	match := strings.Index(out, "Match User deploy")
	if global < 0 {
		t.Fatalf("the directive was not added at all:\n%s", out)
	}
	if global > match {
		t.Errorf("the directive was appended inside the trailing Match block, so it "+
			"applies to that block only:\n%s", out)
	}
}

func TestAppendWithoutAMatchBlockGoesAtTheEnd(t *testing.T) {
	out := string(setSSHDDirective([]byte("PermitRootLogin no\n"), "PasswordAuthentication", "no"))
	if want := "PermitRootLogin no\nPasswordAuthentication no\n"; out != want {
		t.Errorf("got %q, want %q", out, want)
	}
}

func TestDirectiveAboveAMatchBlockIsRewritten(t *testing.T) {
	in := []byte("PasswordAuthentication yes\n" +
		"\n" +
		"Match User deploy\n" +
		"    X11Forwarding yes\n")

	out := string(setSSHDDirective(in, "PasswordAuthentication", "no"))

	if !strings.Contains(out, "PasswordAuthentication no") {
		t.Errorf("the global directive was not rewritten:\n%s", out)
	}
	if !strings.Contains(out, "Match User deploy") || !strings.Contains(out, "X11Forwarding yes") {
		t.Errorf("the Match block was damaged:\n%s", out)
	}
}
