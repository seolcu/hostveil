package fix_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	agentcheck "github.com/seolcu/hostveil/internal/check/agent"
)

// gateway.bind is left unset, which is loopback, so agent.gateway-exposed stays
// silent and only the four danger findings appear.
func agentRoundTripCases() []roundTrip {
	setup := func(t *testing.T, dir string) check.Checker {
		t.Helper()
		home := filepath.Join(dir, "home")
		configDir := filepath.Join(home, ".openclaw")
		if err := os.MkdirAll(configDir, 0o700); err != nil {
			t.Fatal(err)
		}
		config := filepath.Join(configDir, "openclaw.json")
		writeFixture(t, config, `{
  "tools": {"exec": {"security": "full"}, "elevated": {"enabled": true}},
  "gateway": {"controlUi": {"allowInsecureAuth": true}},
  "browser": {"ssrfPolicy": {"dangerouslyAllowPrivateNetwork": true}}
}
`)
		if err := os.Chmod(config, 0o600); err != nil {
			t.Fatal(err)
		}

		passwd := filepath.Join(dir, "passwd")
		writeFixture(t, passwd, "opuser:x:1000:1000:Agent Operator:"+home+":/bin/bash\n")

		return &agentcheck.Checker{PasswdPath: passwd, Runtimes: agentcheck.DefaultRuntimes()}
	}
	ids := []string{
		"agent.exec-unrestricted", "agent.elevated-enabled",
		"agent.control-ui-insecure", "agent.ssrf-private-network",
	}
	out := make([]roundTrip, 0, len(ids))
	for _, id := range ids {
		out = append(out, roundTrip{want: id, setup: setup})
	}
	return out
}
