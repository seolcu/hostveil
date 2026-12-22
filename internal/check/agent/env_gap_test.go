package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check/checktest"
)

// The environment file can override the gateway's bind.
func TestAnUnreadableEnvFileIsAGap(t *testing.T) {
	var rt Runtime
	for _, r := range DefaultRuntimes() {
		if r.EnvFile != "" {
			rt = r
			break
		}
	}
	if rt.EnvFile == "" {
		t.Fatal("no shipped runtime has an environment file")
	}
	h := newHost(t, "alice")
	h.mkdir("alice", rt.Markers[0], 0o700)
	c := h.checker()
	c.Runtimes = []Runtime{rt}

	if _, err := c.Check(context.Background(), envListening("")); err != nil {
		t.Fatalf("an install without an environment file has no gap: %v", err)
	}
	checktest.Unreadable(t, h.homes["alice"]+"/"+rt.EnvFile)
	_, err := c.Check(context.Background(), envListening(""))
	checktest.WantGap(t, err, rt.EnvFile, "alice")
	if strings.Contains(err.Error(), "sudo") {
		t.Errorf("sudo does not help with a link loop: %v", err)
	}
}
