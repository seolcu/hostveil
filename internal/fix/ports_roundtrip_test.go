package fix_test

import (
	"path/filepath"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	portscheck "github.com/seolcu/hostveil/internal/check/ports"
)

func portsRoundTripCases() []roundTrip {
	setup := func(t *testing.T, dir string) check.Checker {
		t.Helper()
		path := filepath.Join(dir, "redis.conf")
		writeFixture(t, path, "port 6379\nprotected-mode no\n# no bind, protected-mode disabled, no renamed CONFIG\n")
		return &portscheck.Checker{RedisConfigPath: path}
	}
	ids := []string{"ports.redis-bind", "ports.redis-protected-mode", "ports.redis-disable-config"}
	out := make([]roundTrip, 0, len(ids))
	for _, id := range ids {
		out = append(out, roundTrip{want: id, setup: setup})
	}
	return out
}
