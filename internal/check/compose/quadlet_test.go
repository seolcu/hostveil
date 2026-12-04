package compose

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/seolcu/hostveil/internal/check/checktest"
	"github.com/seolcu/hostveil/internal/model"
)

func TestPodmanQuadletAuditedWithoutDocker(t *testing.T) {
	dir := t.TempDir()
	unit := `[Unit]
Description=Exposed Redis Quadlet

[Container]
Image=docker.io/library/redis:7
PublishPort=6379:6379
Network=host
PodmanArgs=--privileged
Volume=/var/run/docker.sock:/var/run/docker.sock

[Service]
Restart=always
`
	if err := os.WriteFile(filepath.Join(dir, "redis.container"), []byte(unit), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Checker{QuadletDirs: []string{dir}}
	env := checktest.New().Without("docker").Env()

	ok, reason := c.Available(context.Background(), env)
	if !ok {
		t.Fatalf("expected compose checker available when Quadlets exist, got skip: %s", reason)
	}
	fs, err := c.Check(context.Background(), env)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	ids := map[string]model.Finding{}
	for _, f := range fs {
		ids[f.ID] = f
	}
	for _, want := range []string{"compose.ds001", "compose.ds016", "compose.ds018", "compose.dr001"} {
		fnd, found := ids[want]
		if !found {
			t.Errorf("missing expected Quadlet finding %s; got %v", want, keys(ids))
			continue
		}
		if fnd.Remediation != model.RemediationManual {
			t.Errorf("%s remediation = %v, want Manual", want, fnd.Remediation)
		}
	}
}
