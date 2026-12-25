package proxy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/check/checktest"
	"github.com/seolcu/hostveil/internal/compose"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

// nginxRoot lays out a fake /etc/nginx.
func nginxRoot(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// noDocker is a host with neither Docker nor fail2ban, so only the packaged-proxy
// audit has anything to report.
func noDocker() platform.Env {
	return scriptFail2ban(checktest.New().Without("docker"), false).Env()
}

func has(fs []model.Finding, id string) *model.Finding {
	for i := range fs {
		if fs[i].ID == id {
			return &fs[i]
		}
	}
	return nil
}

func TestDeprecatedTLSVersionsAreFound(t *testing.T) {
	root := nginxRoot(t, map[string]string{
		"nginx.conf": "http {\n  include conf.d/*.conf;\n}\n",
		"conf.d/tls.conf": "server {\n" +
			"  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n" +
			"}\n",
	})
	c := &Checker{NginxRoot: root}

	fs, err := c.Check(context.Background(), noDocker())
	if err != nil {
		t.Fatalf("nothing went unexamined here: %v", err)
	}
	f := has(fs, "proxy.tls-deprecated-protocols")
	if f == nil {
		t.Fatalf("expected proxy.tls-deprecated-protocols, got %v", fs)
	}
	if f.Evidence["protocols"] != "TLSv1, TLSv1.1" {
		t.Errorf("evidence names %q; it has to name which ones, because the fix is to "+
			"remove exactly those", f.Evidence["protocols"])
	}
	if f.Severity != model.SeverityMedium {
		t.Errorf("severity = %v, want medium", f.Severity)
	}
}

// "tlsv1" is a prefix of "tlsv1.2", so a prefix match would flag the recommended
// configuration.
func TestModernTLSIsNotFlagged(t *testing.T) {
	for _, line := range []string{
		"ssl_protocols TLSv1.2 TLSv1.3;",
		"ssl_protocols TLSv1.3;",
		"  ssl_protocols   TLSv1.2   TLSv1.3 ;",
	} {
		root := nginxRoot(t, map[string]string{"nginx.conf": line + "\n"})
		fs, err := (&Checker{NginxRoot: root}).Check(context.Background(), noDocker())
		if err != nil {
			t.Fatal(err)
		}
		if f := has(fs, "proxy.tls-deprecated-protocols"); f != nil {
			t.Errorf("%q was flagged, naming %q", line, f.Evidence["protocols"])
		}
	}
}

func TestCommentedDirectivesAreIgnored(t *testing.T) {
	root := nginxRoot(t, map[string]string{
		"nginx.conf": "# ssl_protocols TLSv1 TLSv1.1;\n#autoindex on;\n",
	})
	fs, err := (&Checker{NginxRoot: root}).Check(context.Background(), noDocker())
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("a commented example is not a setting, got %v", fs)
	}
}

func TestDirectoryListingIsFound(t *testing.T) {
	root := nginxRoot(t, map[string]string{
		"nginx.conf":         "include sites-enabled/*;\n",
		"sites-enabled/site": "server {\n  location /files {\n    autoindex on;\n  }\n}\n",
	})
	fs, err := (&Checker{NginxRoot: root}).Check(context.Background(), noDocker())
	if err != nil {
		t.Fatal(err)
	}
	if f := has(fs, "proxy.directory-listing"); f == nil {
		t.Fatalf("expected proxy.directory-listing, got %v", fs)
	}
	if f := has(fs, "proxy.directory-listing"); f.Evidence["config"] == "" {
		t.Error("the finding must name the file, or the operator cannot act on it")
	}
}

func TestAutoindexOffIsNotAFinding(t *testing.T) {
	root := nginxRoot(t, map[string]string{"nginx.conf": "autoindex off;\n"})
	fs, err := (&Checker{NginxRoot: root}).Check(context.Background(), noDocker())
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("autoindex off is the default and is not a finding, got %v", fs)
	}
}

// Debian's nginx.conf is almost empty; the settings are in the included files.
func TestIncludesAreFollowed(t *testing.T) {
	root := nginxRoot(t, map[string]string{
		"nginx.conf":           "user www-data;\ninclude conf.d/*.conf;\ninclude sites-enabled/*;\n",
		"conf.d/ssl.conf":      "ssl_protocols TLSv1.1 TLSv1.2;\n",
		"sites-enabled/vhost":  "location / { autoindex on; }\n",
		"sites-available/unus": "ssl_protocols TLSv1;\n", // not included, must not be read
	})
	fs, err := (&Checker{NginxRoot: root}).Check(context.Background(), noDocker())
	if err != nil {
		t.Fatal(err)
	}
	if has(fs, "proxy.tls-deprecated-protocols") == nil || has(fs, "proxy.directory-listing") == nil {
		t.Fatalf("both included files must be read, got %v", fs)
	}
	// Debian stages unserved vhosts in sites-available.
	if f := has(fs, "proxy.tls-deprecated-protocols"); f.Evidence["protocols"] == "TLSv1, TLSv1.1" {
		t.Error("a file nginx does not include was read; sites-available is not served")
	}
}

func TestTraefikInsecureAPIIsFound(t *testing.T) {
	for _, tc := range []struct {
		name string
		svc  compose.Service
	}{
		{"command flag", compose.Service{Image: "traefik:v3.1", Command: []string{"--api.insecure=true", "--providers.docker"}}},
		{"bare command flag", compose.Service{Image: "traefik", Command: []string{"--api.insecure"}}},
		{"environment", compose.Service{Image: "docker.io/library/traefik:v2", Environment: compose.Environment{"TRAEFIK_API_INSECURE": "true"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Checker{
				NginxRoot: filepath.Join(t.TempDir(), "no-nginx"),
				Discover: func(context.Context, platform.CommandRunner) ([]compose.Project, []string, error) {
					return []compose.Project{{
						Name: "edge", File: "/opt/stacks/edge/docker-compose.yml",
						Services: map[string]compose.Service{"proxy": tc.svc},
					}}, nil, nil
				},
			}
			fs, err := c.Check(context.Background(), checktest.New().Docker("27.0").Env())
			if err != nil {
				t.Fatalf("nothing went unexamined: %v", err)
			}
			f := has(fs, "proxy.traefik-api-insecure")
			if f == nil {
				t.Fatalf("expected proxy.traefik-api-insecure, got %v", fs)
			}
			if f.Severity != model.SeverityHigh {
				t.Errorf("severity = %v, want high: an unauthenticated dashboard lists every "+
					"backend address behind the proxy", f.Severity)
			}
			if f.Evidence["set-in"] == "" {
				t.Error("the finding must say where the setting is, or it cannot be removed")
			}
		})
	}
}

func TestTraefikWithoutTheInsecureAPIIsClean(t *testing.T) {
	for _, tc := range []struct {
		name string
		svc  compose.Service
	}{
		{"api without insecure", compose.Service{Image: "traefik:v3.1", Command: []string{"--api=true", "--providers.docker"}}},
		{"explicitly off", compose.Service{Image: "traefik:v3.1", Command: []string{"--api.insecure=false"}}},
		{"env explicitly off", compose.Service{Image: "traefik", Environment: compose.Environment{"TRAEFIK_API_INSECURE": "false"}}},
		// The image decides which program reads the flag.
		{"not traefik", compose.Service{Image: "nginx:alpine", Command: []string{"--api.insecure=true"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Checker{
				NginxRoot: filepath.Join(t.TempDir(), "no-nginx"),
				Discover: func(context.Context, platform.CommandRunner) ([]compose.Project, []string, error) {
					return []compose.Project{{Name: "edge", Services: map[string]compose.Service{"traefik": tc.svc}}}, nil, nil
				},
			}
			fs, err := c.Check(context.Background(), checktest.New().Docker("27.0").Env())
			if err != nil {
				t.Fatal(err)
			}
			if f := has(fs, "proxy.traefik-api-insecure"); f != nil {
				t.Errorf("flagged %v", f.Evidence)
			}
		})
	}
}

func TestAHostWithNoProxyIsSkipped(t *testing.T) {
	c := &Checker{NginxRoot: filepath.Join(t.TempDir(), "nope")}
	ok, why := c.Available(context.Background(), noDocker())
	if ok {
		t.Fatal("a host with no nginx and no Docker has no reverse proxy to audit")
	}
	if why == "" {
		t.Error("a skip with no reason is the thing every domain here has to avoid")
	}
}

func TestUnreadableConfigDegradesRatherThanPassing(t *testing.T) {
	root := nginxRoot(t, map[string]string{"nginx.conf": "include conf.d/*.conf;\n"})
	secret := filepath.Join(root, "conf.d", "ssl.conf")
	if err := os.MkdirAll(filepath.Dir(secret), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte("ssl_protocols TLSv1;\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads mode-000 files, so the gap cannot be staged")
	}

	_, err := (&Checker{NginxRoot: root}).Check(context.Background(), noDocker())
	var partial *check.PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("an unreadable include must degrade the domain, got %v", err)
	}
	if !strings.Contains(partial.Reason, "ssl.conf") {
		t.Errorf("the reason must name what went unread, got %q", partial.Reason)
	}
}

func TestImageBaseRegistryPortAndTraefikShellCommand(t *testing.T) {
	if got := imageBase("localhost:5000/org/traefik:v3.1"); got != "traefik" {
		t.Errorf("imageBase = %q, want traefik", got)
	}
	if got := imageBase("registry.internal:8443/caddy@sha256:abc"); got != "caddy" {
		t.Errorf("imageBase = %q, want caddy", got)
	}
	svc := compose.Service{
		Name:    "proxy",
		Image:   "localhost:5000/traefik:v3",
		Command: compose.StringOrList{"--providers.docker=true --api.insecure=1"},
	}
	if !isTraefik(svc) {
		t.Fatal("expected registry-port traefik image to be recognized")
	}
	where, ok := traefikInsecureAPI(svc)
	if !ok || where != "command: --api.insecure=1" {
		t.Errorf("traefikInsecureAPI = (%q, %v), want (command: --api.insecure=1, true)", where, ok)
	}
	proj := compose.Project{
		Name:     "edge",
		File:     "/srv/docker-compose.yml",
		Files:    []string{"/srv/docker-compose.yml", "/srv/docker-compose.override.yml"},
		Services: map[string]compose.Service{"proxy": svc},
	}
	fs, _, _ := auditCompose([]compose.Project{proj})
	if len(fs) != 1 || fs[0].Metadata["files"] != "/srv/docker-compose.yml"+model.PathListSeparator+"/srv/docker-compose.override.yml" {
		t.Errorf("traefik finding metadata files = %+v", fs)
	}
}

// nginx has no nesting limit. The last file includes the first, and the cycle
// must end.
func TestDeeplyNestedIncludesAreRead(t *testing.T) {
	files := map[string]string{"nginx.conf": "include n0.conf;\n"}
	for i := range 20 {
		files[fmt.Sprintf("n%d.conf", i)] = fmt.Sprintf("include n%d.conf;\n", i+1)
	}
	files["n20.conf"] = "autoindex on;\ninclude nginx.conf;\n"
	_, listing, unread := auditNginx(nginxRoot(t, files))
	if len(listing) != 1 || len(unread) != 0 {
		t.Errorf("listing = %v, unread = %v; want n20.conf read", listing, unread)
	}
}

func TestAQuotedNginxIncludeIsFollowed(t *testing.T) {
	root := nginxRoot(t, map[string]string{
		"nginx.conf":        "include \"conf.d/*.conf\";\n",
		"conf.d/files.conf": "autoindex on;\n",
	})
	_, listing, unread := auditNginx(root)
	if len(listing) != 1 || len(unread) != 0 {
		t.Errorf("listing = %v, unread = %v; want the included file and no gap", listing, unread)
	}
}
