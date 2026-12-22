package firewall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/check/checktest"
	"github.com/seolcu/hostveil/internal/model"
)

// dockerHost is a host with ufw active and Docker reachable.
func dockerHost(ps, dockerUser string) *checktest.Runner {
	return checktest.New().Only("ufw", "iptables", "docker").Outputs(map[string]string{
		"ufw status":         "Status: active\n",
		"ufw status verbose": "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n", "docker version --format {{.Server.Version}}": "27.3.1\n",
		"docker ps --format {{.Names}}\t{{.Ports}}": ps,
		"iptables -S DOCKER-USER":                   dockerUser,
	})
}

// emptyDockerUser is Docker's default chain, which filters nothing.
const emptyDockerUser = "-N DOCKER-USER\n-A DOCKER-USER -j RETURN\n"

func checkWith(t *testing.T, r *checktest.Runner) ([]model.Finding, error) {
	t.Helper()
	c := &Checker{DaemonConfigPath: filepath.Join(t.TempDir(), "absent.json")}
	return c.Check(context.Background(), r.Env())
}

func TestPublishedPortsBypassingUFWAreHigh(t *testing.T) {
	r := dockerHost("cache\t0.0.0.0:6379->6379/tcp, :::6379->6379/tcp\ndb\t0.0.0.0:5432->5432/tcp\n", emptyDockerUser)

	fs, err := checkWith(t, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d (%v)", len(fs), fs)
	}
	f := fs[0]
	if f.ID != "firewall.docker-bypass" {
		t.Errorf("id = %q", f.ID)
	}
	if f.Severity != model.SeverityHigh {
		t.Errorf("severity = %v, want high", f.Severity)
	}
	// IPv4 and IPv6 of one port are one entry, ordered by port.
	if got, want := f.Evidence["published"], "5432 (db), 6379 (cache)"; got != want {
		t.Errorf("published = %q, want %q", got, want)
	}
}

func TestLoopbackPublishedPortIsNotABypass(t *testing.T) {
	r := dockerHost("cache\t127.0.0.1:6379->6379/tcp\n", emptyDockerUser)

	fs, err := checkWith(t, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("loopback-published port is not exposed, got %v", fs)
	}
}

func TestUnpublishedPortIsNotABypass(t *testing.T) {
	r := dockerHost("cache\t6379/tcp\n", emptyDockerUser)

	fs, err := checkWith(t, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("an unpublished container port is not exposed, got %v", fs)
	}
}

func TestFilteredDockerUserChainSuppressesTheFinding(t *testing.T) {
	filtered := "-N DOCKER-USER\n-A DOCKER-USER -s 10.0.0.0/8 -j RETURN\n-A DOCKER-USER -j DROP\n"
	r := dockerHost("cache\t0.0.0.0:6379->6379/tcp\n", filtered)

	fs, err := checkWith(t, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("a filtered DOCKER-USER chain means the bypass is closed, got %v", fs)
	}
}

func TestDockerNotManagingIptablesSuppressesTheFinding(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "daemon.json")
	if err := os.WriteFile(cfg, []byte(`{"iptables": false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r := dockerHost("cache\t0.0.0.0:6379->6379/tcp\n", emptyDockerUser)

	c := &Checker{DaemonConfigPath: cfg}
	fs, err := c.Check(context.Background(), r.Env())
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("Docker is not managing iptables, so ufw applies; got %v", fs)
	}
}

func TestDaemonConfigWithoutIptablesKeyStillFlags(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "daemon.json")
	if err := os.WriteFile(cfg, []byte(`{"log-driver": "json-file"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r := dockerHost("cache\t0.0.0.0:6379->6379/tcp\n", emptyDockerUser)

	c := &Checker{DaemonConfigPath: cfg}
	fs, err := c.Check(context.Background(), r.Env())
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Errorf("an unrelated daemon.json must not disarm the check, got %v", fs)
	}
}

func TestNoDockerNoBypass(t *testing.T) {
	r := checktest.New().Only("ufw").Outputs(map[string]string{"ufw status": "Status: active\n", "ufw status verbose": "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"})
	fs, err := checkWith(t, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("no Docker, no bypass; got %v", fs)
	}
}

func TestBypassOnFirewalld(t *testing.T) {
	r := checktest.New().Only("firewall-cmd", "iptables", "docker").Outputs(map[string]string{
		"firewall-cmd --state":            "running\n",
		"firewall-cmd --get-default-zone": "public\n", "firewall-cmd --zone=public --list-all": "public (active)\n  target: default\n",
		"docker version --format {{.Server.Version}}": "27.3.1\n",
		"docker ps --format {{.Names}}\t{{.Ports}}":   "cache\t0.0.0.0:6379->6379/tcp\n",
		"iptables -S DOCKER-USER":                     emptyDockerUser,
	})
	fs, err := checkWith(t, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID != "firewall.docker-bypass" || fs[0].Evidence["firewall"] != "firewalld" {
		t.Errorf("expected firewall.docker-bypass with firewall=firewalld, got %v", fs)
	}
}

// Assuming closed would hide an exposure, and assuming open would accuse a host
// that may be configured correctly.
func TestUnreadableDockerUserChainIsPartial(t *testing.T) {
	r := dockerHost("cache\t0.0.0.0:6379->6379/tcp\n", "")
	r.Unscript("iptables", "-S", "DOCKER-USER")

	fs, err := checkWith(t, r)
	if len(fs) != 0 {
		t.Errorf("must not invent a finding from unread evidence, got %v", fs)
	}
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("want a PartialError so the axis reports Degraded, got %v", err)
	}
}

func TestSpecificIPAndPortRangesBypassUFW(t *testing.T) {
	ps := "cache\t192.168.1.10:6379->6379/tcp, [::1]:6380->6380/tcp\napp\t0.0.0.0:8000-8010->8000-8010/tcp\n"
	r := dockerHost(ps, emptyDockerUser)

	fs, err := checkWith(t, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID != "firewall.docker-bypass" {
		t.Fatalf("want firewall.docker-bypass, got %v", fs)
	}
	if got, want := fs[0].Evidence["published"], "6379 (cache), 8000-8010 (app)"; got != want {
		t.Errorf("published = %q, want %q", got, want)
	}
}

func TestDockerPSFailureIsPartial(t *testing.T) {
	r := dockerHost("", emptyDockerUser)
	r.Unscript("docker", "ps", "--format", "{{.Names}}\t{{.Ports}}")

	_, err := checkWith(t, r)
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("want PartialError when docker ps fails, got %v", err)
	}
}
