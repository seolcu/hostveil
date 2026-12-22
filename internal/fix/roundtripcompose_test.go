package fix_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check/checktest"
	composecheck "github.com/seolcu/hostveil/internal/check/compose"
	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/model"
)

// A base file and an override. The checker reads the merge docker computes, so the
// fix has to work out which file decides it.

const composeBase = `services:
  redis:
    image: redis:7-alpine
    ports:
      - "6379:6379"
`

const composeOverride = `services:
  redis:
    ports:
      - "6379:6379"
`

// composeMerged is what `docker compose -f base -f override config` prints:
// compose appends port mappings across files, so the publication appears twice.
const composeMerged = `services:
  redis:
    image: redis:7-alpine
    ports:
      - mode: ingress
        target: 6379
        published: "6379"
        protocol: tcp
      - mode: ingress
        target: 6379
        published: "6379"
        protocol: tcp
`

// composeHost writes a base+override project and returns the checker that reads it,
// along with the two paths.
func composeHost(t *testing.T, dir string) (*composecheck.Checker, string, string) {
	t.Helper()
	base := filepath.Join(dir, "docker-compose.yml")
	override := filepath.Join(dir, "docker-compose.override.yml")
	for path, body := range map[string]string{base: composeBase, override: composeOverride} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return composecheck.New(), base, override
}

func composeRunner(base, override string) *checktest.Runner {
	return checktest.ComposeProjects(map[string]string{"stack": base + "," + override}).
		Script(composeMerged, "docker", "compose", "-f", base, "-f", override, "config")
}

// Both files publish the port and compose appends them, so rewriting either one
// leaves the other binding 0.0.0.0. The fix must decline and say why.
func TestTheComposeFixDoesNotEditAFileThatDoesNotDecide(t *testing.T) {
	dir := t.TempDir()
	checker, base, override := composeHost(t, dir)
	env := composeRunner(base, override).Env()

	found := runCheckerIn(t, checker, env)
	f, ok := found["compose.ds018"]
	if !ok {
		t.Fatalf("the checker did not report an exposed datastore on a project whose merge publishes 6379 on every interface; it found %v", keysOf(found))
	}

	_, _, err := fix.Default().Build(f)
	if err == nil {
		t.Fatal("the fix edits one file while the other still publishes the port on every interface")
	}
	for _, want := range []string{base, override, "leave the port open"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the fix declined without naming %q: %v", want, err)
		}
	}
}

// A base binding redis to loopback and an override republishing it: one file
// publishes the port on every interface, so that file is the one to edit.
func TestTheComposeFixEditsTheOverrideThatPublishesThePort(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "docker-compose.yml")
	override := filepath.Join(dir, "docker-compose.override.yml")
	if err := os.WriteFile(base, []byte(`services:
  redis:
    image: redis:7-alpine
    ports:
      - "127.0.0.1:6379:6379"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(override, []byte(composeOverride), 0o600); err != nil {
		t.Fatal(err)
	}

	checker := composecheck.New()
	env := composeRunner(base, override).Env()
	found := runCheckerIn(t, checker, env)
	f, ok := found["compose.ds018"]
	if !ok {
		t.Fatalf("the checker did not report the exposure the merge produces; it found %v", keysOf(found))
	}

	fx, ok, err := fix.Default().Build(f)
	if err != nil || !ok {
		t.Fatalf("the fix declined the one layout it can resolve: %v (registered=%v)", err, ok)
	}
	if got := fx.Actions[0].Path; got != override {
		t.Errorf("the fix targets %s; the file that publishes the port on every interface is %s",
			filepath.Base(got), filepath.Base(override))
	}

	in, err := os.ReadFile(fx.Actions[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	out, err := fx.Actions[0].Transform(in)
	if err != nil {
		t.Fatalf("transform: %v", err)
	}
	if !strings.Contains(string(out), "127.0.0.1:6379:6379") {
		t.Errorf("the override still publishes on every interface after the fix:\n%s", out)
	}
}

// The bare service name is what docker compose expects; f.Service carries the
// project as well.
func TestBuildRepullImagePassesAllComposeFiles(t *testing.T) {
	f := model.NewFinding("cve.outdated-image", "t", model.SeverityHigh, model.SourceCVE, model.RemediationReview,
		model.WithService("stack/web"),
		model.WithMetadata("file", "/opt/stack/docker-compose.yml"),
		model.WithMetadata("files", "/opt/stack/docker-compose.yml"+model.PathListSeparator+"/opt/stack/docker-compose.override.yml"),
		model.WithMetadata("service", "web"),
		model.WithEvidence("reference", "tag"))
	fx, ok, err := fix.Default().Build(f)
	if err != nil || !ok {
		t.Fatalf("Build: ok=%v err=%v", ok, err)
	}
	wantPull := "docker compose -f /opt/stack/docker-compose.yml -f /opt/stack/docker-compose.override.yml pull web"
	wantUp := "docker compose -f /opt/stack/docker-compose.yml -f /opt/stack/docker-compose.override.yml up -d web"
	if got := strings.Join(fx.Actions[0].Commands[0], " "); got != wantPull {
		t.Errorf("pull = %q, want %q", got, wantPull)
	}
	if got := strings.Join(fx.Actions[0].Commands[1], " "); got != wantUp {
		t.Errorf("up = %q, want %q", got, wantUp)
	}
	if got := strings.Join(fx.Actions[1].Commands[0], " "); got != wantPull {
		t.Errorf("pull only = %q, want %q", got, wantPull)
	}
}
