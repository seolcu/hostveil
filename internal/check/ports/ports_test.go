package ports

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/check/checktest"
	"github.com/seolcu/hostveil/internal/check/firewall"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// noFirewall is a host with no firewall tooling at all.
func noFirewall(ss string) *checktest.Runner {
	return checktest.New().Without(firewall.ProbedTools...).Listeners(ss)
}

func findByID(fs []model.Finding, id string) (model.Finding, bool) {
	for _, f := range fs {
		if f.ID == id {
			return f, true
		}
	}
	return model.Finding{}, false
}

func TestUnavailableWithoutSS(t *testing.T) {
	c := New()
	ok, reason := c.Available(context.Background(), platform.Env{Runner: checktest.New().Without("ss")})
	if ok {
		t.Fatal("ports checker should be unavailable without ss")
	}
	if reason == "" {
		t.Error("expected a skip reason")
	}
}

func TestExposedDatastoreFlagged(t *testing.T) {
	ss := `LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=999,fd=6))
LISTEN 0 128 [::]:6379 [::]:* users:(("redis-server",pid=999,fd=7))`
	fs, err := hermetic().Check(context.Background(), platform.Env{Runner: checktest.New().Listeners(ss)})
	if err != nil {
		t.Fatal(err)
	}
	f, ok := findByID(fs, "ports.exposed-datastore")
	if !ok {
		t.Fatalf("expected ports.exposed-datastore, got %v", fs)
	}
	if f.Severity != model.SeverityHigh {
		t.Errorf("severity = %v, want high", f.Severity)
	}
	if f.Evidence["port"] != "6379" || f.Evidence["process"] != "redis-server" {
		t.Errorf("evidence = %v", f.Evidence)
	}
	count := 0
	for _, x := range fs {
		if x.ID == "ports.exposed-datastore" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected 1 datastore finding across v4+v6, got %d", count)
	}
}

func TestTwoDistinctDatastoresBothCounted(t *testing.T) {
	ss := `LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=1,fd=6))
LISTEN 0 128 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=2,fd=5))`
	fs, err := hermetic().Check(context.Background(), platform.Env{Runner: checktest.New().Listeners(ss)})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	count := 0
	for _, f := range fs {
		if f.ID == "ports.exposed-datastore" {
			count++
			if seen[f.Key()] {
				t.Errorf("two datastores collapsed to the same Key %q", f.Key())
			}
			seen[f.Key()] = true
		}
	}
	if count != 2 {
		t.Fatalf("expected 2 distinct datastore findings, got %d (%v)", count, fs)
	}
}

func TestLoopbackDatastoreNotFlagged(t *testing.T) {
	ss := `LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=888,fd=5))
LISTEN 0 128 [::1]:5432 [::]:* users:(("postgres",pid=888,fd=6))`
	fs, err := hermetic().Check(context.Background(), platform.Env{Runner: checktest.New().Listeners(ss)})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("loopback-bound datastore should not be flagged, got %v", fs)
	}
}

func TestAdminPanelFlagged(t *testing.T) {
	ss := `LISTEN 0 128 0.0.0.0:9000 0.0.0.0:* users:(("portainer",pid=42,fd=3))`
	fs, err := hermetic().Check(context.Background(), platform.Env{Runner: checktest.New().Listeners(ss)})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findByID(fs, "ports.exposed-admin"); !ok {
		t.Fatalf("expected ports.exposed-admin, got %v", fs)
	}
}

func TestWebminAndProxmoxRecognizedAsAdminPanels(t *testing.T) {
	ss := `LISTEN 0 128 0.0.0.0:10000 0.0.0.0:* users:(("miniserv",pid=42,fd=3))
LISTEN 0 128 0.0.0.0:8006 0.0.0.0:* users:(("pveproxy",pid=43,fd=3))`
	fs, err := hermetic().Check(context.Background(), platform.Env{Runner: checktest.New().Listeners(ss)})
	if err != nil {
		t.Fatal(err)
	}
	var admins int
	for _, f := range fs {
		if f.ID == "ports.exposed-admin" {
			admins++
		}
	}
	if admins != 2 {
		t.Fatalf("expected 2 admin-panel findings (Webmin, Proxmox), got %d: %v", admins, fs)
	}
}

func TestGenericExposedOnlyWithoutFirewall(t *testing.T) {
	ss := `LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))
LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("myapp",pid=7,fd=3))`

	noFW := noFirewall(ss)
	fs, err := hermetic().Check(context.Background(), platform.Env{Runner: noFW})
	if err != nil {
		t.Fatal(err)
	}
	f, ok := findByID(fs, "ports.exposed")
	if !ok {
		t.Fatalf("expected ports.exposed with no firewall, got %v", fs)
	}
	if f.Severity != model.SeverityLow {
		t.Errorf("generic exposure severity = %v, want low", f.Severity)
	}
	if strings.Contains(f.Evidence["ports"], "22") {
		t.Errorf("SSH port must be excluded from generic exposure, got %q", f.Evidence["ports"])
	}
	if !strings.Contains(f.Evidence["ports"], "8080") {
		t.Errorf("expected port 8080 listed, got %q", f.Evidence["ports"])
	}

	withFW := checktest.New().Listeners(ss).Outputs(map[string]string{"ufw status": "Status: active\n"})
	fs2, err := hermetic().Check(context.Background(), platform.Env{Runner: withFW})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findByID(fs2, "ports.exposed"); ok {
		t.Errorf("generic exposure should be suppressed when a firewall is active, got %v", fs2)
	}
}

func TestZoneScopedLoopbackIgnored(t *testing.T) {
	// [::1%lo] is host-only.
	ss := `LISTEN 0 128 [::1%lo]:6379 [::]:* users:(("redis-server",pid=9,fd=6))`
	fs, err := hermetic().Check(context.Background(), platform.Env{Runner: noFirewall(ss)})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("zone-scoped loopback bind should not be flagged, got %v", fs)
	}
}

func TestHeaderRowSkipped(t *testing.T) {
	// `ss` without -H prints a header row.
	ss := `State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
LISTEN 0      511    0.0.0.0:6379       0.0.0.0:*         users:(("redis-server",pid=1,fd=6))`
	fs, err := hermetic().Check(context.Background(), platform.Env{Runner: checktest.New().Listeners(ss)})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findByID(fs, "ports.exposed-datastore"); !ok {
		t.Errorf("expected the redis listener parsed past the header, got %v", fs)
	}
}

func TestMalformedLinesSkipped(t *testing.T) {
	ss := "garbage line without enough fields\nLISTEN\n\n"
	fs, err := hermetic().Check(context.Background(), platform.Env{Runner: noFirewall(ss)})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("malformed ss output should yield no findings, got %v", fs)
	}
}

// Flagging would be noise on a firewalled host, and silence would hide an
// exposure, so the domain has to say it could not tell.
func TestGenericExposureWhenFirewallStateUnreadable(t *testing.T) {
	ss := `LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*
LISTEN 0 128 0.0.0.0:22 0.0.0.0:*`
	// ufw is installed but unscripted, so it does not answer.
	r := checktest.New().Without("firewall-cmd", "nft").Listeners(ss)

	fs, err := hermetic().Check(context.Background(), platform.Env{Runner: r})

	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("expected a PartialError so the domain reports Degraded, got %v", err)
	}
	if _, ok := findByID(fs, "ports.exposed"); ok {
		t.Error("must not claim generic exposure when the firewall state is unknown")
	}
}

// hermetic has no Redis or cloudflared paths, so the test machine's own files do
// not affect the findings.
func hermetic() *Checker { return &Checker{} }

func TestRedisConfigParsingAndPartialFirewallOrder(t *testing.T) {
	// One non-loopback bind address is enough to flag, and an omitted
	// protected-mode is yes.
	fs := redisFindings([]byte("bind 127.0.0.1 192.168.1.5\nrename-command CONFIG \"\"\n"), "/etc/redis/redis.conf")
	ids := map[string]bool{}
	for _, f := range fs {
		ids[f.ID] = true
	}
	if !ids["ports.redis-bind"] {
		t.Error("bind with non-loopback address must flag ports.redis-bind")
	}
	if ids["ports.redis-protected-mode"] {
		t.Error("omitted protected-mode defaults to yes and must not flag")
	}

	// The last bind wins, and -::1 is loopback.
	fs2 := redisFindings([]byte("bind 0.0.0.0\nbind 127.0.0.1 -::1\nprotected-mode no\nrename-command CONFIG \"\"\n"), "/etc/redis/redis.conf")
	ids2 := map[string]bool{}
	for _, f := range fs2 {
		ids2[f.ID] = true
	}
	if ids2["ports.redis-bind"] {
		t.Error("last bind to 127.0.0.1 -::1 is loopback-only")
	}
	if !ids2["ports.redis-protected-mode"] {
		t.Error("explicit protected-mode no must flag")
	}

	// The Redis config is read even when the firewall state is unknown.
	dir := t.TempDir()
	redisConf := filepath.Join(dir, "redis.conf")
	if err := os.WriteFile(redisConf, []byte("bind 0.0.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := checktest.New().Only("ss", "ufw").
		Listeners("LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:((\"app\",pid=1,fd=3))\n")
	c := &Checker{RedisConfigPath: redisConf}
	got, err := c.Check(context.Background(), r.Env())
	var pe *check.PartialError
	if !errors.As(err, &pe) {
		t.Fatalf("want PartialError for unknown firewall, got %v", err)
	}
	foundRedis := false
	for _, f := range got {
		if f.ID == "ports.redis-bind" {
			foundRedis = true
		}
	}
	if !foundRedis {
		t.Errorf("redis findings must be included alongside PartialError; got %v", got)
	}
}

func TestVPNBoundListenerNotFlagged(t *testing.T) {
	ipOut := "1: lo    inet 127.0.0.1/8 scope host lo\n" +
		"2: eth0    inet 192.168.1.50/24 scope global eth0\n" +
		"3: tailscale0    inet 100.64.10.20/32 scope global tailscale0\n"
	ss := `LISTEN 0 128 100.64.10.20:5432 0.0.0.0:* users:(("postgres",pid=1,fd=5))
LISTEN 0 128 100.64.10.20:9000 0.0.0.0:* users:(("portainer",pid=2,fd=6))`
	r := checktest.New().Listeners(ss).
		Script(ipOut, platform.VPNAddressesArgv()...)
	fs, err := hermetic().Check(context.Background(), r.Env())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findByID(fs, "ports.exposed-datastore"); ok {
		t.Fatalf("VPN-bound datastore must not be flagged; got %v", fs)
	}
	if _, ok := findByID(fs, "ports.exposed-admin"); ok {
		t.Fatalf("VPN-bound admin panel must not be flagged; got %v", fs)
	}
}

func TestCloudflaredTunnelExposedFlagged(t *testing.T) {
	dir := t.TempDir()
	cfPath := filepath.Join(dir, "config.yml")
	cfg := `tunnel: 1234
ingress:
  - hostname: db.example.com
    service: tcp://127.0.0.1:5432
  - hostname: protected.example.com
    service: http://127.0.0.1:9000
    originRequest:
      access:
        required: true
  - service: http_status:404
`
	if err := os.WriteFile(cfPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Checker{CloudflaredConfigPaths: []string{cfPath}}
	fs, err := c.Check(context.Background(), checktest.New().Listeners("").Env())
	if err != nil {
		t.Fatal(err)
	}
	f, ok := findByID(fs, "ports.tunnel-exposed")
	if !ok {
		t.Fatalf("expected ports.tunnel-exposed, got %v", fs)
	}
	if f.Severity != model.SeverityHigh || f.Service != "db.example.com" {
		t.Errorf("unexpected finding: %+v", f)
	}
	count := 0
	for _, x := range fs {
		if x.ID == "ports.tunnel-exposed" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected 1 tunnel-exposed finding (protected route must be skipped), got %d", count)
	}
}

func TestModernSelfHostedAdminPortsFlagged(t *testing.T) {
	ss := `LISTEN 0 128 0.0.0.0:11434 0.0.0.0:* users:(("ollama",pid=1,fd=5))
LISTEN 0 128 0.0.0.0:5678 0.0.0.0:* users:(("node",pid=2,fd=6))`
	fs, err := hermetic().Check(context.Background(), checktest.New().Listeners(ss).Env())
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, f := range fs {
		if f.ID == "ports.exposed-admin" {
			count++
		}
	}
	if count != 2 {
		t.Errorf("expected 2 exposed-admin findings for Ollama and n8n, got %d (%v)", count, fs)
	}
}

func TestUnreadableServiceConfigsAreGaps(t *testing.T) {
	dir := t.TempDir()
	redis, tunnel := filepath.Join(dir, "redis.conf"), filepath.Join(dir, "config.yml")
	c := &Checker{RedisConfigPath: redis, CloudflaredConfigPaths: []string{tunnel}}
	env := checktest.New().Listeners("").Env()
	if _, err := c.Check(context.Background(), env); err != nil {
		t.Fatalf("files that do not exist are not a gap: %v", err)
	}

	checktest.Unreadable(t, redis)
	if err := os.WriteFile(tunnel, []byte("ingress: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := c.Check(context.Background(), env)
	checktest.WantGap(t, err, redis, tunnel)

	if err := os.Remove(tunnel); err != nil {
		t.Fatal(err)
	}
	checktest.Unreadable(t, tunnel)
	_, err = c.Check(context.Background(), env)
	checktest.WantGap(t, err, tunnel)

	c.RedisConfigPath = ""
	if _, err := c.Check(context.Background(), checktest.New().Without("cloudflared").Listeners("").Env()); err != nil {
		t.Errorf("a host without cloudflared has no tunnel gap: %v", err)
	}
}
