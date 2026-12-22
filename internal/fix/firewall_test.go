package fix

import (
	"slices"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

func firewallFinding(opts ...model.FindingOption) model.Finding {
	base := []model.FindingOption{
		model.WithEvidence("available", "ufw"),
		model.WithEvidence("ssh_port", "22"),
	}
	return model.NewFinding("firewall.inactive", "No active host firewall", model.SeverityHigh,
		model.SourceFirewall, model.RemediationReview, append(base, opts...)...)
}

// Two SSH ports at once is how an operator changes the port without locking
// themselves out, so every one has to be open before the policy closes.
func TestTheFirewallFixAllowsEverySSHPortBeforeItClosesEverything(t *testing.T) {
	fx, err := buildEnableFirewall(firewallFinding(model.WithEvidence("ssh_port", "22,2222")))
	if err != nil {
		t.Fatalf("no fix for a finding that names the ports: %v", err)
	}
	if got := fx.EffectiveKind(); got != model.RemediationReview {
		t.Errorf("EffectiveKind = %v, want Review; this cannot be rolled back", got)
	}
	if err := Validate(fx); err != nil {
		t.Error(err)
	}
	want := []string{"ufw allow 22/tcp", "ufw allow 2222/tcp", "ufw --force enable"}
	if got := commandLines(fx); !slices.Equal(got, want) {
		t.Errorf("runs %q, want %q", got, want)
	}
	if !strings.Contains(fx.Actions[0].Warning, "2222") {
		t.Errorf("the warning does not name both ports: %q", fx.Actions[0].Warning)
	}
}

// A port list that does not fully parse must not enable a default-deny policy: a
// guess, or allowing only the readable part, can lock the operator out.
func TestNoFirewallFixWithoutEverySSHPort(t *testing.T) {
	for _, raw := range []string{"", "ssh", "70000", "0", "22,", "22,nonsense"} {
		if _, err := buildEnableFirewall(firewallFinding(model.WithEvidence("ssh_port", raw))); err == nil {
			t.Errorf("ssh_port=%q built a fix", raw)
		}
	}
	f := firewallFinding()
	delete(f.Evidence, "ssh_port")
	if _, err := buildEnableFirewall(f); err == nil {
		t.Error("a finding with no ssh_port built a fix")
	}
}

func TestNoFirewallFixWithoutUfw(t *testing.T) {
	f := firewallFinding()
	f.Evidence["available"] = "nftables, iptables"
	if _, err := buildEnableFirewall(f); err == nil {
		t.Error("a fix was offered for a host with no ufw")
	}
}

// ufw on a Proxmox VE host would manage the same chains as the platform's own
// firewall and drop the web interface and the cluster traffic.
func TestNoUfwFixOnAProxmoxHost(t *testing.T) {
	f := firewallFinding()
	f.Evidence["available"] = "ufw, pve-firewall, iptables"
	if _, err := buildEnableFirewall(f); err == nil {
		t.Error("offered to enable ufw on a Proxmox VE host")
	}
}
