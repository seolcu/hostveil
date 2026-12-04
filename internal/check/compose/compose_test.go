package compose

import (
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/compose"
	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/model"
)

// findingsFor parses a compose fragment and audits its single service,
// returning the finding IDs produced.
func findingsFor(t *testing.T, yaml string) map[string]model.Finding {
	t.Helper()
	proj, err := compose.Parse("test.yml", []byte(yaml))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	byID := map[string]model.Finding{}
	for _, name := range proj.ServiceNames() {
		for _, f := range auditService(proj.Services[name]) {
			if f.Validate() != nil {
				t.Errorf("rule produced invalid finding: %+v", f)
			}
			byID[f.ID] = f
		}
	}
	return byID
}

func TestDetectsCriticalMisconfigurations(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "docker socket",
			yaml: `services:
  app:
    image: myapp
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro`,
			want: "compose.ds016",
		},
		{
			name: "exposed redis",
			yaml: `services:
  cache:
    image: redis:7
    ports:
      - "6379:6379"`,
			want: "compose.ds018",
		},
		{
			name: "privileged",
			yaml: `services:
  app:
    image: myapp
    privileged: true`,
			want: "compose.ds001",
		},
		{
			name: "host network",
			yaml: `services:
  app:
    image: myapp
    network_mode: host`,
			want: "compose.dr001",
		},
		{
			name: "sensitive host mount rw",
			yaml: `services:
  app:
    image: myapp
    volumes:
      - /etc:/host/etc`,
			want: "compose.ds017",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := findingsFor(t, tc.yaml)
			if _, ok := got[tc.want]; !ok {
				t.Errorf("expected %s, got %v", tc.want, keys(got))
			}
		})
	}
}

func TestLoopbackBoundPortIsNotFlagged(t *testing.T) {
	got := findingsFor(t, `services:
  cache:
    image: redis:7
    ports:
      - "127.0.0.1:6379:6379"`)
	if _, ok := got["compose.ds018"]; ok {
		t.Error("loopback-bound datastore should not be flagged as exposed")
	}
}

func TestHardenedServiceIsClean(t *testing.T) {
	got := findingsFor(t, `services:
  app:
    image: myapp:1.2.3
    read_only: true
    restart: unless-stopped
    user: "1000:1000"
    mem_limit: 256m
    security_opt:
      - no-new-privileges:true
    healthcheck:
      test: ["CMD", "true"]
    ports:
      - "127.0.0.1:8080:80"`)
	// Only allow the low-severity "no healthcheck"? It has one. Should be clean.
	if len(got) != 0 {
		t.Errorf("hardened service produced findings: %v", keys(got))
	}
}

func TestHostNamespaceSharingDetected(t *testing.T) {
	got := findingsFor(t, `services:
  monitor:
    image: myapp
    pid: host
    ipc: host`)
	if f, ok := got["compose.ds020"]; !ok {
		t.Errorf("expected compose.ds020 for pid: host, got %v", keys(got))
	} else if f.Severity != model.SeverityHigh {
		t.Errorf("ds020 severity = %v, want high", f.Severity)
	}
	if f, ok := got["compose.ds021"]; !ok {
		t.Errorf("expected compose.ds021 for ipc: host, got %v", keys(got))
	} else if f.Severity != model.SeverityMedium {
		t.Errorf("ds021 severity = %v, want medium", f.Severity)
	}
}

func TestServiceScopedNamespacesNotFlagged(t *testing.T) {
	got := findingsFor(t, `services:
  app:
    image: myapp
    pid: "service:db"
    ipc: "service:db"`)
	if _, ok := got["compose.ds020"]; ok {
		t.Error("pid scoped to another service should not be flagged")
	}
	if _, ok := got["compose.ds021"]; ok {
		t.Error("ipc scoped to another service should not be flagged")
	}
}

func TestWritableRootFilesystemDetected(t *testing.T) {
	got := findingsFor(t, `services:
  app:
    image: myapp`)
	f, ok := got["compose.ds022"]
	if !ok {
		t.Fatalf("expected compose.ds022 for a service without read_only, got %v", keys(got))
	}
	if f.Severity != model.SeverityLow {
		t.Errorf("ds022 severity = %v, want low", f.Severity)
	}

	clean := findingsFor(t, `services:
  app:
    image: myapp
    read_only: true`)
	if _, ok := clean["compose.ds022"]; ok {
		t.Error("read_only: true should not be flagged")
	}
}

func TestInlineSecretDetected(t *testing.T) {
	got := findingsFor(t, `services:
  db:
    image: myapp
    environment:
      POSTGRES_PASSWORD: hunter2secret
      OTHER_VAR: ${FROM_ENV}`)
	f, ok := got["compose.dr005"]
	if !ok {
		t.Fatalf("expected inline secret finding, got %v", keys(got))
	}
	if f.Severity != model.SeverityHigh {
		t.Errorf("inline secret severity = %v, want high", f.Severity)
	}
}

// The same file written the other way. compose accepts a list of KEY=value
// as well as a map, and the fixtures here only ever used the map, so the
// list branch of the parser was executed by no test in the repository, and a
// break in it would not fail: the service would come back with no environment
// and a compose file full of passwords would audit clean.
func TestInlineSecretDetectedInTheListForm(t *testing.T) {
	got := findingsFor(t, `services:
  db:
    image: myapp
    environment:
      - POSTGRES_PASSWORD=hunter2secret
      - OTHER_VAR=${FROM_ENV}`)
	if _, ok := got["compose.dr005"]; !ok {
		t.Errorf("a hardcoded secret in the list form was not detected, got %v", keys(got))
	}
}

// And the pass-through form, which names a variable and takes its value from
// the host's environment. There is no secret in the file, and reading the
// name as the value would report one on a file that hardcodes nothing.
func TestPassThroughVariableIsNotAHardcodedSecret(t *testing.T) {
	got := findingsFor(t, `services:
  db:
    image: myapp
    environment:
      - POSTGRES_PASSWORD`)
	if _, ok := got["compose.dr005"]; ok {
		t.Error("`- POSTGRES_PASSWORD` with no value was reported as a hardcoded secret")
	}
}

func TestReferencedSecretNotFlagged(t *testing.T) {
	got := findingsFor(t, `services:
  db:
    image: myapp
    environment:
      POSTGRES_PASSWORD: ${DB_PASSWORD}`)
	if _, ok := got["compose.dr005"]; ok {
		t.Error("a ${VAR} reference should not be flagged as a hardcoded secret")
	}
}

func TestImageBasename(t *testing.T) {
	cases := map[string]string{
		"redis":                        "redis",
		"redis:7":                      "redis",
		"docker.io/library/redis":      "redis",
		"docker.io/library/redis:7":    "redis",
		"ghcr.io/user/app:v1.2":        "app",
		"registry:5000/team/db:latest": "db",
	}
	for in, want := range cases {
		if got := imageBasename(in); got != want {
			t.Errorf("imageBasename(%q) = %q, want %q", in, got, want)
		}
	}
}

func keys(m map[string]model.Finding) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestLongFormPortParsing covers the long-syntax port mapping.
func TestLongFormPortParsing(t *testing.T) {
	got := findingsFor(t, `services:
  cache:
    image: redis
    ports:
      - target: 6379
        published: "6379"
        host_ip: 0.0.0.0`)
	if _, ok := got["compose.ds018"]; !ok {
		t.Errorf("long-form 0.0.0.0 port should flag exposed datastore, got %v", keys(got))
	}
	if !strings.HasPrefix("compose.ds018", "compose.") {
		t.Fatal("sanity")
	}
}

// TestEmittedFindingsCarryWhatTheirFixNeeds catches a whole class of silent
// failure. classify swallows a fix-builder error and demotes the finding to
// Manual, so a checker that forgets a piece of evidence its builder reads
// produces a finding that looks correct, scores correctly, and simply never
// offers the fix that is registered for it. ds019 shipped that way: it
// recorded the image but not the host port that buildBindLoopback requires.
func TestEmittedFindingsCarryWhatTheirFixNeeds(t *testing.T) {
	// One service per rule that has a registered fix.
	yaml := `services:
  panel:
    image: portainer/portainer-ce
    ports:
      - "9000:9000"
  cache:
    image: redis
    ports:
      - "6379:6379"
  app:
    image: myapp
    ports:
      - "8080:80"
`
	proj, err := compose.Parse("/tmp/docker-compose.yml", []byte(yaml))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	registry := fix.Default()
	var checked int
	for _, name := range proj.ServiceNames() {
		for _, f := range auditService(proj.Services[name]) {
			// Mirror what Checker.Check attaches before the engine sees it.
			f.Metadata = mergeMeta(f.Metadata, map[string]string{
				"file":    "/tmp/docker-compose.yml",
				"service": name,
			})
			if !registry.Has(f.ID) {
				continue
			}
			checked++
			if _, ok, err := registry.Build(f); err != nil || !ok {
				t.Errorf("%s (%s): a fix is registered but will not build, so classify "+
					"silently demotes it to Manual: ok=%v err=%v", f.ID, name, ok, err)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no findings with registered fixes were exercised; the check is vacuous")
	}
}

// A password the file takes from .env is not hardcoded in it, even though
// the merged config docker compose prints shows the value.
func TestInlineSecretReadsTheEnvironmentAsWritten(t *testing.T) {
	s := compose.Service{Name: "db",
		Environment:    compose.Environment{"POSTGRES_PASSWORD": "s3cretvalue123456"},
		RawEnvironment: compose.Environment{"POSTGRES_PASSWORD": "${PGPASS}"}}
	if _, flagged := ruleInlineSecret(s); flagged {
		t.Error("${PGPASS} is a reference; the secret lives in .env")
	}
	s.RawEnvironment["POSTGRES_PASSWORD"] = "${PGPASS:-s3cretvalue123456}"
	if _, flagged := ruleInlineSecret(s); !flagged {
		t.Error("a literal default is written into the compose file")
	}
}

func TestSecurityOptNormalizationRootImageHealthcheckAndRuntimeRules(t *testing.T) {
	if got := imageBasename("redis@sha256:abcdef"); got != "redis" {
		t.Errorf("imageBasename digest = %q, want redis", got)
	}
	if got := imageBasename("localhost:5000/org/postgres:16@sha256:abc"); got != "postgres" {
		t.Errorf("imageBasename registry port = %q, want postgres", got)
	}

	for _, user := range []string{"0:1000", "root:staff", ":1000"} {
		if _, flagged := ruleRunsAsRoot(compose.Service{Name: "app", User: user}); !flagged {
			t.Errorf("user %q should be flagged as root", user)
		}
	}
	if _, flagged := ruleRunsAsRoot(compose.Service{Name: "app", User: "1000:0"}); flagged {
		t.Error("user 1000:0 is non-root UID")
	}

	for _, opt := range []string{"no-new-privileges", "no-new-privileges=true", "no-new-privileges:true"} {
		if _, flagged := ruleNoNewPrivileges(compose.Service{Name: "app", SecurityOpt: []string{opt}}); flagged {
			t.Errorf("security_opt %q should satisfy no-new-privileges", opt)
		}
	}
	if _, flagged := ruleSeccompUnconfined(compose.Service{Name: "app", SecurityOpt: []string{"seccomp=unconfined"}}); !flagged {
		t.Error("seccomp=unconfined must be flagged")
	}
	if _, flagged := ruleAppArmorUnconfined(compose.Service{Name: "app", SecurityOpt: []string{"apparmor=unconfined"}}); !flagged {
		t.Error("apparmor=unconfined must be flagged")
	}

	// Standalone container gets seccomp, apparmor, and userns rules.
	c := compose.Container{
		Name: "solo",
		Service: compose.Service{
			Name:        "solo",
			Image:       "alpine:3",
			UsernsMode:  "host",
			SecurityOpt: []string{"seccomp=unconfined", "apparmor=unconfined"},
		},
	}
	fs := auditContainer(c)
	gotIDs := map[string]bool{}
	for _, item := range fs {
		gotIDs[item.ID] = true
	}
	for _, want := range []string{"compose.ds023", "compose.ds024", "compose.ds026"} {
		if !gotIDs[want] {
			t.Errorf("auditContainer missing %s; got %v", want, gotIDs)
		}
	}

	// Healthcheck disable: true and test: ["NONE"] mean no healthcheck.
	for _, yml := range []string{
		"services:\n  a:\n    image: alpine\n    healthcheck:\n      disable: true\n",
		"services:\n  a:\n    image: alpine\n    healthcheck:\n      test: [\"NONE\"]\n",
	} {
		proj, err := compose.Parse("x.yml", []byte(yml))
		if err != nil {
			t.Fatal(err)
		}
		if _, flagged := ruleNoHealthcheck(proj.Services["a"]); !flagged {
			t.Errorf("disabled healthcheck should still trigger ds012:\n%s", yml)
		}
	}

	// Deterministic env key ordering in ruleInlineSecret.
	secretSvc := compose.Service{
		Name: "app",
		RawEnvironment: compose.Environment{
			"Z_API_SECRET": "supersecretvalue123",
			"A_API_SECRET": "supersecretvalue456",
			"M_API_SECRET": "supersecretvalue789",
		},
	}
	for range 20 {
		found, ok := ruleInlineSecret(secretSvc)
		if !ok || found.Evidence["variable"] != "A_API_SECRET" {
			t.Fatalf("expected deterministic first sorted key A_API_SECRET, got %v (%v)", found.Evidence["variable"], ok)
		}
	}
}

func TestReadOnlySocketProxyAcceptedAndWritableFlagged(t *testing.T) {
	ro := findingsFor(t, `services:
  socket-proxy:
    image: tecnativa/docker-socket-proxy:latest
    environment:
      CONTAINERS: "1"
      POST: "0"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro`)
	if _, ok := ro["compose.ds016"]; ok {
		t.Errorf("read-only docker-socket-proxy should not flag compose.ds016")
	}

	rw := findingsFor(t, `services:
  socket-proxy:
    image: tecnativa/docker-socket-proxy:latest
    environment:
      CONTAINERS: "1"
      POST: "1"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro`)
	if _, ok := rw["compose.ds016"]; !ok {
		t.Errorf("writable docker-socket-proxy (POST=1) must flag compose.ds016")
	}
}

func TestModernAdminPanelImagesFlagged(t *testing.T) {
	for _, img := range []string{"ollama/ollama:latest", "n8nio/n8n:latest", "ghcr.io/moghtech/komodo-core:latest", "jc21/nginx-proxy-manager:latest"} {
		got := findingsFor(t, "services:\n  svc:\n    image: "+img+"\n    ports:\n      - \"8080:8080\"")
		if _, ok := got["compose.ds019"]; !ok {
			t.Errorf("exposed %s should flag compose.ds019, got %v", img, keys(got))
		}
	}
}
