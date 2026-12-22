package firewall

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/check/checktest"
	"github.com/seolcu/hostveil/internal/model"
)

// ufwOutputs scripts an active ufw with the given default line.
func ufwOutputs(defaultLine string) map[string]string {
	return map[string]string{
		"ufw status":         "Status: active\n",
		"ufw status verbose": "Status: active\n" + defaultLine,
	}
}

func firewalldOutputs(target string) map[string]string {
	return map[string]string{
		"firewall-cmd --state":                  "running\n",
		"firewall-cmd --get-default-zone":       "public\n",
		"firewall-cmd --zone=public --list-all": "public (active)\n  target: " + target + "\n  services: ssh dhcpv6-client\n",
	}
}

func checkFindings(t *testing.T, r *checktest.Runner) ([]model.Finding, error) {
	t.Helper()
	return New().Check(context.Background(), r.Env())
}

func TestDefaultAllowIsFlagged(t *testing.T) {
	for _, tc := range []struct {
		name    string
		runner  *checktest.Runner
		wantHit bool
	}{
		{
			"ufw denying inbound is clean",
			checktest.New().Only("ufw").Outputs(ufwOutputs("Default: deny (incoming), allow (outgoing), disabled (routed)\n")),
			false,
		},
		{
			"ufw rejecting inbound is clean",
			checktest.New().Only("ufw").Outputs(ufwOutputs("Default: reject (incoming), allow (outgoing), disabled (routed)\n")),
			false,
		},
		{
			"ufw allowing inbound is flagged",
			checktest.New().Only("ufw").Outputs(ufwOutputs("Default: allow (incoming), allow (outgoing), disabled (routed)\n")),
			true,
		},
		{
			// Outgoing is allowed on nearly every host.
			"denying inbound while allowing outbound is clean",
			checktest.New().Only("ufw").Outputs(ufwOutputs("Default: deny (incoming), allow (outgoing), allow (routed)\n")),
			false,
		},
		{
			"firewalld with the default target is clean",
			checktest.New().Only("firewall-cmd").Outputs(firewalldOutputs("default")),
			false,
		},
		{
			"firewalld with an explicit DROP target is clean",
			checktest.New().Only("firewall-cmd").Outputs(firewalldOutputs("DROP")),
			false,
		},
		{
			"firewalld with an ACCEPT target is flagged",
			checktest.New().Only("firewall-cmd").Outputs(firewalldOutputs("ACCEPT")),
			true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs, err := checkFindings(t, tc.runner)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			got := false
			for _, f := range fs {
				if f.ID == "firewall.default-allow" {
					got = true
				}
			}
			if got != tc.wantHit {
				t.Errorf("firewall.default-allow fired = %v, want %v (findings: %v)", got, tc.wantHit, fs)
			}
		})
	}
}

func TestUnreadablePolicyDegradesRatherThanAccuses(t *testing.T) {
	// The verbose query is unscripted, so it fails as it does without root.
	r := checktest.New().Only("ufw").Outputs(map[string]string{"ufw status": "Status: active\n"})
	fs, err := checkFindings(t, r)
	for _, f := range fs {
		if f.ID == "firewall.default-allow" {
			t.Error("an unreadable policy produced the finding; it must only degrade")
		}
	}
	var pe *check.PartialError
	if !errors.As(err, &pe) {
		t.Fatalf("err = %v, want a PartialError so the axis is marked degraded", err)
	}
}

func TestUnreadableFirewalldZoneDegrades(t *testing.T) {
	r := checktest.New().Only("firewall-cmd").Outputs(map[string]string{
		"firewall-cmd --state":            "running\n",
		"firewall-cmd --get-default-zone": "public\n",
		// --list-all is unscripted, so it fails.
	})
	_, err := checkFindings(t, r)
	var pe *check.PartialError
	if !errors.As(err, &pe) {
		t.Fatalf("err = %v, want a PartialError", err)
	}
}

func TestNftablesNeedsNoSecondQuery(t *testing.T) {
	r := checktest.New().Only("nft").Outputs(map[string]string{
		"nft list ruleset": "table inet filter {\n chain input {\n type filter hook input priority 0; policy drop;\n }\n}\n",
	})
	fs, err := checkFindings(t, r)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(fs) != 0 {
		t.Errorf("a drop-policy nftables ruleset must be clean, got %v", fs)
	}
}

func TestDefaultAllowFindingNamesItsFrontEnd(t *testing.T) {
	for which, want := range map[string]string{"ufw": "ufw default deny incoming", "firewalld": "--set-target"} {
		f := defaultAllowFinding(which)
		if f.Evidence["firewall"] != which {
			t.Errorf("%s: evidence names %q", which, f.Evidence["firewall"])
		}
		if !strings.Contains(f.HowToFix, want) {
			t.Errorf("%s: how-to-fix does not carry %q: %s", which, want, f.HowToFix)
		}
		if err := f.Validate(); err != nil {
			t.Errorf("%s: invalid finding: %v", which, err)
		}
	}
}
