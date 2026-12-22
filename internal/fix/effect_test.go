package fix_test

import (
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/fix/fixtest"
)

// A container keeps its configuration until it is recreated, so an edit that does
// not say so would have the re-check report the finding gone while the port is
// still open.
func TestEveryComposeEditSaysItIsNotInForceYet(t *testing.T) {
	r := fix.Default()
	var checked int
	for _, id := range r.Patterns() {
		if !strings.HasPrefix(id, "compose.") {
			continue
		}
		fx, ok, err := r.Build(fixtest.Finding(id))
		if err != nil || !ok {
			continue
		}
		for i, a := range fx.Actions {
			if a.Kind != fix.ActionEdit {
				continue
			}
			checked++
			if a.TakesEffectOn == "" {
				t.Errorf("%s action %d edits a compose file and does not say what puts the change into force; "+
					"the re-check will read the file it just wrote and report the finding gone", id, i)
			}
			if !strings.Contains(a.Warning, "recreate") && !strings.Contains(a.Warning, "up -d") {
				t.Errorf("%s action %d does not tell the operator the container is unchanged until it is recreated: %q",
					id, i, a.Warning)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no compose edit action was reached; the walk is not building anything")
	}
}

// An edit that is in force once written must not declare itself pending, or the
// state would mean nothing.
func TestAnImmediateEditDoesNotClaimToBePending(t *testing.T) {
	r := fix.Default()
	for _, id := range r.Patterns() {
		if !strings.HasPrefix(id, "ssh.") && !strings.HasPrefix(id, "fileperms.") {
			continue
		}
		fx, ok, err := r.Build(fixtest.Finding(id))
		if err != nil || !ok {
			continue
		}
		for i, a := range fx.Actions {
			if a.TakesEffectOn != "" {
				t.Errorf("%s action %d declares it takes effect on %q; this edit is the artifact the checker reads",
					id, i, a.TakesEffectOn)
			}
		}
	}
}
