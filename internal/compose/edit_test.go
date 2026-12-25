package compose

import (
	"strings"
	"testing"
)

func loadOrFail(t *testing.T, yaml string) *Doc {
	t.Helper()
	d, err := Load([]byte(yaml))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return d
}

func TestAddSecurityOpt(t *testing.T) {
	d := loadOrFail(t, "services:\n  app:\n    image: myapp\n")
	if err := d.AddSecurityOpt("app", "no-new-privileges:true"); err != nil {
		t.Fatal(err)
	}
	out, _ := d.Bytes()
	if !strings.Contains(string(out), "no-new-privileges:true") {
		t.Errorf("security_opt not added:\n%s", out)
	}
	// Applying it again does not duplicate it.
	_ = d.AddSecurityOpt("app", "no-new-privileges:true")
	out2, _ := d.Bytes()
	if strings.Count(string(out2), "no-new-privileges") != 1 {
		t.Errorf("security_opt duplicated:\n%s", out2)
	}
}

func TestSetScalarRestart(t *testing.T) {
	d := loadOrFail(t, "services:\n  app:\n    image: myapp\n")
	if err := d.SetScalar("app", "restart", "unless-stopped"); err != nil {
		t.Fatal(err)
	}
	out, _ := d.Bytes()
	if !strings.Contains(string(out), "restart: unless-stopped") {
		t.Errorf("restart not set:\n%s", out)
	}
}

func TestBindPortLoopback(t *testing.T) {
	d := loadOrFail(t, "services:\n  cache:\n    image: redis\n    ports:\n      - \"6379:6379\"\n")
	if err := d.BindPortLoopback("cache", "6379"); err != nil {
		t.Fatal(err)
	}
	out, _ := d.Bytes()
	if !strings.Contains(string(out), "127.0.0.1:6379:6379") {
		t.Errorf("port not rebound to loopback:\n%s", out)
	}
	proj, err := Parse("x.yml", out)
	if err != nil {
		t.Fatalf("edited file no longer parses: %v", err)
	}
	for _, p := range proj.Services["cache"].Ports {
		if p.ExposedOnAllInterfaces() {
			t.Error("port still exposed after loopback bind")
		}
	}
}

func TestEditMissingServiceErrors(t *testing.T) {
	d := loadOrFail(t, "services:\n  app:\n    image: myapp\n")
	if err := d.SetScalar("nope", "restart", "always"); err == nil {
		t.Error("expected error for missing service")
	}
}

// FuzzEdit checks that the editors never panic, always render YAML that a later
// fix can load, and leave everything outside the edited service as it was.
func FuzzEdit(f *testing.F) {
	f.Add("services:\n  a:\n    image: x\n    ports:\n      - \"80:80\"\n")
	f.Add("services:\n  a:\n    image: x\n    security_opt:\n      - seccomp:unconfined\n")
	f.Add("services:\n  a:\n    image: x\n    privileged: true\n    cap_add: [SYS_ADMIN]\n    volumes:\n      - /etc:/e\n")
	f.Fuzz(func(t *testing.T, yaml string) {
		d, err := Load([]byte(yaml))
		if err != nil {
			return
		}
		if len(d.root.Content) == 0 {
			return
		}
		_ = d.AddSecurityOpt("a", "no-new-privileges:true")
		_ = d.SetScalar("a", "restart", "unless-stopped")
		_ = d.BindPortLoopback("a", "80")
		_ = d.RemoveKey("a", "privileged")
		_ = d.RemoveCapAdd("a", "SYS_ADMIN")
		_ = d.RemoveSecurityOpt("a", "seccomp:unconfined")
		_ = d.SetVolumeReadOnly("a", "/etc")
		_ = d.RemoveVolume("a", "/var/run/docker.sock")
		_ = d.SetReadOnlyRootfs("a", []string{"/tmp"})
		out, err := d.Bytes()
		if err != nil {
			return
		}
		if _, err := Load(out); err != nil {
			t.Fatalf("edit produced un-reloadable YAML: %v\ninput:\n%s\noutput:\n%s", err, yaml, out)
		}
		assertOnlyServiceChanged(t, "a", []byte(yaml), out)
	})
}

// A single-field fix changes only the affected line, and leaves aligned comments
// and blank lines alone.
func TestMinimalDiffPreservesUnchangedLines(t *testing.T) {
	src := `# A media server stack.
services:
  jellyfin:
    image: jellyfin/jellyfin:10.8.0   # intentionally old
    ports:
      - "8096:8096"                    # published on 0.0.0.0

  redis:
    image: redis:6.0                   # intentionally old
    ports:
      - "6379:6379"                    # datastore on 0.0.0.0
`
	want := `# A media server stack.
services:
  jellyfin:
    image: jellyfin/jellyfin:10.8.0   # intentionally old
    ports:
      - "8096:8096"                    # published on 0.0.0.0

  redis:
    image: redis:6.0                   # intentionally old
    ports:
      - "127.0.0.1:6379:6379"                    # datastore on 0.0.0.0
`
	d := loadOrFail(t, src)
	if err := d.BindPortLoopback("redis", "6379"); err != nil {
		t.Fatal(err)
	}
	out, err := d.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != want {
		t.Errorf("minimal diff not preserved.\n--- got ---\n%s\n--- want ---\n%s", out, want)
	}
}

// A flow sequence defeats the minimal path.
func TestMinimalDiffFallbackStillCorrect(t *testing.T) {
	d := loadOrFail(t, "services:\n  cache:\n    image: redis\n    ports: [\"6379:6379\"]\n")
	if err := d.BindPortLoopback("cache", "6379"); err != nil {
		t.Fatal(err)
	}
	out, err := d.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "127.0.0.1:6379:6379") {
		t.Errorf("fallback did not apply the bind:\n%s", out)
	}
	proj, err := Parse("x.yml", out)
	if err != nil {
		t.Fatalf("fallback produced unparseable YAML: %v", err)
	}
	for _, p := range proj.Services["cache"].Ports {
		if p.ExposedOnAllInterfaces() {
			t.Error("port still exposed after fallback bind")
		}
	}
}

func TestIPv6PortsAndMultiEntryBindLoopback(t *testing.T) {
	src := `services:
  cache:
    image: redis:7
    ports:
      - "0.0.0.0:6379:6379"
      - "[::]:6379:6379"
      - "[::1]:6380:6380"
    volumes:
      - /etc:/etc:rw,propagation=rprivate
      - /var:/var:rro
`
	proj, err := Parse("x.yml", []byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	svc := proj.Services["cache"]
	if len(svc.Ports) != 3 {
		t.Fatalf("ports = %+v", svc.Ports)
	}
	if !svc.Ports[1].ExposedOnAllInterfaces() || svc.Ports[1].HostPort != "6379" {
		t.Errorf("IPv6 wildcard port parsed as %+v", svc.Ports[1])
	}
	if svc.Ports[2].ExposedOnAllInterfaces() || svc.Ports[2].HostIP != "::1" {
		t.Errorf("IPv6 loopback port parsed as %+v", svc.Ports[2])
	}
	if svc.Volumes[0].ReadOnly {
		t.Errorf("rw,propagation=rprivate volume was misread as read-only")
	}
	if !svc.Volumes[1].ReadOnly {
		t.Errorf("rro volume was not marked read-only")
	}

	d := loadOrFail(t, src)
	if err := d.BindPortLoopback("cache", "6379"); err != nil {
		t.Fatalf("BindPortLoopback: %v", err)
	}
	out, err := d.Bytes()
	if err != nil {
		t.Fatalf("Bytes: %v", err)
	}
	projAfter, err := Parse("x.yml", out)
	if err != nil {
		t.Fatalf("Parse after: %v", err)
	}
	for _, p := range projAfter.Services["cache"].Ports {
		if p.ExposedOnAllInterfaces() {
			t.Errorf("port still exposed after rebinding all entries: %+v\n%s", p, out)
		}
	}
}
