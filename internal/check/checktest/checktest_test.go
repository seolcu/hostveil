package checktest

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/seolcu/hostveil/internal/platform"
)

func TestOnlyAndWithoutAreOppositeDefaults(t *testing.T) {
	if _, err := New().LookPath("anything"); err != nil {
		t.Errorf("the default host has every binary: %v", err)
	}
	if _, err := New().Only("ufw").LookPath("nft"); err == nil {
		t.Error("Only(ufw) must not leave nft on the host")
	}
	if _, err := New().Only("ufw").LookPath("ufw"); err != nil {
		t.Errorf("Only(ufw) must leave ufw: %v", err)
	}
	if _, err := New().Only().LookPath("ufw"); err == nil {
		t.Error("Only() with no names is a host with no binaries")
	}
	if _, err := New().Without("ss").LookPath("ss"); err == nil {
		t.Error("Without(ss) must remove ss")
	}
	if _, err := New().Without("ss").LookPath("ufw"); err != nil {
		t.Errorf("Without(ss) leaves everything else: %v", err)
	}
	if _, err := New().Only("ufw").Also("nft").LookPath("nft"); err != nil {
		t.Errorf("Also must extend the Only set: %v", err)
	}
}

func TestUnscriptedCommandErrors(t *testing.T) {
	r := New().Script("hello\n", "echo", "hello")
	out, err := r.Run(context.Background(), "echo", "hello")
	if err != nil || string(out) != "hello\n" {
		t.Fatalf("scripted command: %q, %v", out, err)
	}
	if _, err := r.Run(context.Background(), "echo", "goodbye"); err == nil {
		t.Error("an unscripted command must error")
	}
	if _, err := r.Unscript("echo", "hello").Run(context.Background(), "echo", "hello"); err == nil {
		t.Error("Unscript must put the command back to erroring")
	}
}

func TestScriptedProbesUsePlatformsArgv(t *testing.T) {
	r := New().Docker("27.0.3")
	if ok, reason := platform.DockerReachable(context.Background(), r); !ok {
		t.Errorf("Docker() did not satisfy the real probe: %q", reason)
	}
	if ok, _ := platform.DockerReachable(context.Background(), New().DockerDown("permission denied")); ok {
		t.Error("DockerDown() must make the real probe report the daemon unreachable")
	}
	if !IsDockerProbe("docker", platform.DockerProbeArgv()[1:]) {
		t.Error("IsDockerProbe does not recognize platform's own argv")
	}
	if IsDockerProbe("docker", []string{"ps"}) {
		t.Error("IsDockerProbe matched something that is not the probe")
	}

	ls, err := platform.Listeners(context.Background(),
		New().Listeners(`LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=1,fd=6))`))
	if err != nil {
		t.Fatalf("Listeners() did not satisfy the real caller: %v", err)
	}
	if len(ls) != 1 {
		t.Errorf("parsed %d listeners, want 1", len(ls))
	}
	if _, err := platform.Listeners(context.Background(), New()); err == nil {
		t.Error("an unscripted ss must surface as an error")
	}
}

func TestComposeProjectsIsOrdered(t *testing.T) {
	r := ComposeProjects(map[string]string{"zeta": "/z.yml", "alpha": "/a.yml"})
	out, err := r.Run(context.Background(), "docker", "compose", "ls", "--all", "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []composeLS
	if err := json.Unmarshal(out, &rows); err != nil {
		t.Fatalf("not the JSON docker prints: %v", err)
	}
	if len(rows) != 2 || rows[0].Name != "alpha" || rows[1].Name != "zeta" {
		t.Errorf("projects out of order: %+v", rows)
	}
	if rows[0].ConfigFiles != "/a.yml" {
		t.Errorf("config file lost: %+v", rows[0])
	}
	if ok, _ := platform.DockerReachable(context.Background(), r); !ok {
		t.Error("ComposeProjects must script a reachable daemon")
	}
}

var _ platform.CommandRunner = (*Runner)(nil)
