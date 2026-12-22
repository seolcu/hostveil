package compose

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/seolcu/hostveil/internal/check/checktest"
)

// Compose appends port mappings across files, so the base file alone shows a
// loopback binding while the datastore is published on every interface.
func TestAnOverrideFileChangesWhatIsExposed(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "docker-compose.yml")
	over := filepath.Join(dir, "docker-compose.override.yml")
	write(t, base, "services:\n  cache:\n    image: redis:7\n    ports:\n      - \"127.0.0.1:6379:6379\"\n")
	write(t, over, "services:\n  cache:\n    ports:\n      - \"6379:6379\"\n")

	r := checktest.New().Docker("27.0.3").
		Script(`[{"Name":"proj","ConfigFiles":"`+base+`,`+over+`"}]`,
			"docker", "compose", "ls", "--all", "--format", "json").
		Script("name: proj\nservices:\n  cache:\n    image: redis:7\n    ports:\n"+
			"      - mode: ingress\n        host_ip: 127.0.0.1\n        target: 6379\n        published: \"6379\"\n        protocol: tcp\n"+
			"      - mode: ingress\n        target: 6379\n        published: \"6379\"\n        protocol: tcp\n",
			"docker", "compose", "-f", base, "-f", over, "config")

	projects, skipped, err := Discover(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 0 {
		t.Fatalf("nothing should be skipped: %v", skipped)
	}
	if len(projects) != 1 {
		t.Fatalf("got %d projects", len(projects))
	}
	svc := projects[0].Services["cache"]
	var exposed bool
	for _, p := range svc.Ports {
		if p.ExposedOnAllInterfaces() {
			exposed = true
		}
	}
	if !exposed {
		t.Errorf("the override publishes this datastore on every interface and it was not seen: %+v", svc.Ports)
	}
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// realMergedConfig is `docker compose -f base.yml -f override.yml config` copied
// verbatim from Docker 27. `config` normalizes ports, volumes and networks, so a
// hand-written fixture would only agree with the parser. The base binds redis to
// loopback and mounts ./data; the override publishes the port and adds
// privileged.
const realMergedConfig = `name: proj
services:
  cache:
    image: redis:7
    networks:
      default: null
    ports:
      - mode: ingress
        host_ip: 127.0.0.1
        target: 6379
        published: "6379"
        protocol: tcp
      - mode: ingress
        target: 6379
        published: "6379"
        protocol: tcp
    privileged: true
    volumes:
      - type: bind
        source: /srv/proj/data
        target: /data
        bind: {}
  web:
    image: nginx
    networks:
      default: null
    ports:
      - mode: ingress
        target: 80
        published: "8080"
        protocol: tcp
networks:
  default:
    name: proj_default
`

func TestParsesWhatDockerActuallyEmits(t *testing.T) {
	proj, err := Parse("/srv/proj/docker-compose.yml", []byte(realMergedConfig))
	if err != nil {
		t.Fatal(err)
	}
	if len(proj.Services) != 2 {
		t.Fatalf("services = %v", proj.Services)
	}

	cache := proj.Services["cache"]
	if !cache.Privileged {
		t.Error("privileged came from the override and must survive the merge")
	}
	var loopback, everywhere int
	for _, p := range cache.Ports {
		if p.ExposedOnAllInterfaces() {
			everywhere++
		} else if p.Published {
			loopback++
		}
	}
	// Both, because compose appends.
	if everywhere != 1 || loopback != 1 {
		t.Errorf("ports = %+v, want one loopback and one on every interface", cache.Ports)
	}
	// The long volume form, with the relative source already resolved.
	if len(cache.Volumes) != 1 || cache.Volumes[0].Target != "/data" {
		t.Errorf("volumes = %+v", cache.Volumes)
	}
	if p := proj.Services["web"].Ports; len(p) != 1 || !p[0].ExposedOnAllInterfaces() || p[0].HostPort != "8080" {
		t.Errorf("web ports = %+v", p)
	}
}

// Without docker's answer the merge is unknown, so the project must be reported
// as not covered.
func TestAnUnresolvableMergeIsReportedNotGuessed(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "docker-compose.yml")
	over := filepath.Join(dir, "docker-compose.override.yml")
	write(t, base, "services:\n  cache:\n    image: redis:7\n    ports:\n      - \"127.0.0.1:6379:6379\"\n")
	write(t, over, "services:\n  cache:\n    ports:\n      - \"6379:6379\"\n")

	// `config` is left unscripted, so it errors as it does on an unset variable
	// or an old compose.
	r := checktest.New().Docker("27.0.3").
		Script(`[{"Name":"proj","ConfigFiles":"`+base+`,`+over+`"}]`,
			"docker", "compose", "ls", "--all", "--format", "json")

	projects, skipped, err := Discover(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if len(projects) != 0 {
		t.Errorf("a project whose merge could not be resolved must not be audited from one file: %+v", projects)
	}
	if len(skipped) != 1 {
		t.Fatalf("skipped = %v, want the project reported as uncovered", skipped)
	}
}

// An ordinary single-file host whose compose is too old for `config`.
func TestASingleFileStillParsesWithoutDocker(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "docker-compose.yml")
	write(t, base, "services:\n  cache:\n    image: redis:7\n    ports:\n      - \"6379:6379\"\n")

	r := checktest.New().Docker("27.0.3").
		Script(`[{"Name":"proj","ConfigFiles":"`+base+`"}]`,
			"docker", "compose", "ls", "--all", "--format", "json")

	projects, skipped, err := Discover(context.Background(), r)
	if err != nil || len(skipped) != 0 {
		t.Fatalf("err=%v skipped=%v", err, skipped)
	}
	if len(projects) != 1 || !projects[0].Services["cache"].Ports[0].ExposedOnAllInterfaces() {
		t.Errorf("projects = %+v", projects)
	}
}
