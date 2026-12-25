package compose

import (
	"context"
	"os"
	"path/filepath"
	"strings"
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

func quadletDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "web.container"), []byte("[Container]\nImage=nginx\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestUnreadableQuadletsAreAGap(t *testing.T) {
	dir := quadletDir(t)
	checktest.Unreadable(t, filepath.Join(dir, "db.container"))
	closed := filepath.Join(t.TempDir(), "closed")
	checktest.Unreadable(t, closed)

	c := &Checker{QuadletDirs: []string{dir, closed, filepath.Join(dir, "absent")}}
	fs, err := c.Check(context.Background(), checktest.New().Without("docker").Env())
	checktest.WantGap(t, err, "db.container", closed)
	if len(fs) == 0 {
		t.Error("the readable unit was not audited")
	}
	if strings.Contains(err.Error(), "absent") {
		t.Errorf("a directory that does not exist is not a gap: %v", err)
	}

	// Nothing runs these units without Podman, and /root is closed to every scan
	// without root.
	if _, err := c.Check(context.Background(), checktest.New().Without("docker", "podman").Env()); err != nil {
		t.Errorf("a host without Podman has no Quadlet gap: %v", err)
	}

	c.QuadletDirs = []string{closed}
	ok, why := c.Available(context.Background(), checktest.New().Without("docker").Env())
	if ok || !strings.Contains(why, closed) {
		t.Errorf("Available = %v, %q; want a skip that names the unread directory", ok, why)
	}
}

func TestQuadletsDoNotHideAnUnreachableDocker(t *testing.T) {
	c := &Checker{QuadletDirs: []string{quadletDir(t)}}
	_, err := c.Check(context.Background(), checktest.New().DockerDown("permission denied").Env())
	checktest.WantGap(t, err, "Docker")
	if _, err := c.Check(context.Background(), checktest.New().Without("docker").Env()); err != nil {
		t.Errorf("a Podman-only host has no Docker gap: %v", err)
	}
}

func TestQuadletReadsHealthMemoryAndSeccompKeys(t *testing.T) {
	svc := parseQuadlet("web", []byte("[Container]\nImage=x\nHealthCmd=curl -f http://localhost\nMemory=512m\nSeccompProfile=unconfined\nUserNS=host\n"))
	got := map[string]bool{}
	for _, f := range auditQuadlet(quadletUnit{Path: "web.container", Service: svc}) {
		got[f.ID] = true
	}
	for id, want := range map[string]bool{
		"compose.ds012": false, "compose.ds010": false, "compose.ds023": true, "compose.ds026": true,
	} {
		if got[id] != want {
			t.Errorf("%s reported = %v, want %v", id, got[id], want)
		}
	}
	off := parseQuadlet("web", []byte("[Container]\nImage=x\nHealthCmd=none\n"))
	if !off.Healthcheck.Disabled() {
		t.Error("HealthCmd=none turns the healthcheck off")
	}
}

func TestQuadletReadsIPv6PublishPort(t *testing.T) {
	for spec, exposed := range map[string]bool{"[::]:8080:80": true, "[::1]:8080:80/tcp": false, "0.0.0.0:8080:80": true} {
		p, ok := parseQuadletPort(spec)
		if !ok || p.HostPort != "8080" || p.ContainerPort != "80" || p.ExposedOnAllInterfaces() != exposed {
			t.Errorf("%s parsed as %+v, %v", spec, p, ok)
		}
	}
}

func TestQuadletDropInsAreRead(t *testing.T) {
	dir := t.TempDir()
	dropIns := filepath.Join(dir, "web.container.d")
	if err := os.Mkdir(dropIns, 0o755); err != nil {
		t.Fatal(err)
	}
	for p, body := range map[string]string{
		filepath.Join(dir, "web.container"):    "[Container]\nImage=x",
		filepath.Join(dropIns, "10-port.conf"): "[Container]\nPublishPort=8080:80\n",
		filepath.Join(dropIns, "20-net.conf"):  "[Container]\nPodmanArgs=--network=host\n",
	} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	units, unread := discoverQuadlets([]string{dir})
	if len(units) != 1 || len(unread) != 0 {
		t.Fatalf("units = %v, unread = %v", units, unread)
	}
	svc := units[0].Service
	if svc.Image != "x" || len(svc.Ports) != 1 || svc.NetworkMode != "host" {
		t.Errorf("drop-in settings were not applied: %+v", svc)
	}
}
