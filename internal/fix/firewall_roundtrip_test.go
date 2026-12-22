package fix_test

import (
	"context"
	"testing"

	"github.com/seolcu/hostveil/internal/check/checktest"
	firewallcheck "github.com/seolcu/hostveil/internal/check/firewall"
	"github.com/seolcu/hostveil/internal/fix"
)

// firewall.inactive's fix is two ufw commands with no file to read back. The fake
// runner cannot run ufw, so this proves that the checker's evidence is what the
// fix accepts, and that the checker stops reporting the finding once ufw answers
// the way it does after those commands.
func TestFirewallFixActuallyClearsTheFinding(t *testing.T) {
	r := checktest.New().
		Only("ufw", "ss").
		Script("Status: inactive\n", "ufw", "status").
		Listeners("LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n")
	env := r.Env()
	checker := firewallcheck.New()

	before := runCheckerIn(t, checker, env)
	f, ok := before["firewall.inactive"]
	if !ok {
		t.Fatalf("the checker did not flag firewall.inactive on a host built to trip it; it found %v", keysOf(before))
	}
	if f.Evidence["ssh_port"] != "22" {
		t.Fatalf("finding does not carry the SSH port the fix needs: %+v", f.Evidence)
	}

	a := firstAction(t, f)
	if a.Kind != fix.ActionExec {
		t.Fatalf("Kind = %v, want ActionExec", a.Kind)
	}

	for _, cmd := range a.Commands {
		r.Script("", cmd...)
	}
	ctx := context.Background()
	for _, cmd := range a.Commands {
		if _, err := env.Runner.Run(ctx, cmd[0], cmd[1:]...); err != nil {
			t.Fatalf("running %v: %v", cmd, err)
		}
	}
	r.Script("Status: active\n", "ufw", "status")
	r.Script("Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n",
		"ufw", "status", "verbose")

	after := runCheckerIn(t, checker, env)
	if _, still := after["firewall.inactive"]; still {
		t.Error("firewall.inactive survived its own fix")
	}
	if _, allow := after["firewall.default-allow"]; allow {
		t.Error("the fix left ufw's default inbound policy at allow")
	}
}
