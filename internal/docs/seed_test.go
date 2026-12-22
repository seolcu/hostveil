// scripts/measure/seed.sh builds the host the published figures were measured on,
// and demo/provision.sh builds the demo VM. When a path they write is not one a
// checker reads, the domain reports a clean result on a host seeded to be dirty.
package docs

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/check/agent"
	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/json5"
)

var seeders = []string{
	filepath.Join("scripts", "measure", "seed.sh"),
	filepath.Join("demo", "provision.sh"),
}

// homeRelWrite finds paths a seeder installs under a home directory.
var homeRelWrite = regexp.MustCompile(`(?:\$SEED_HOME|/home/[a-z_][a-z0-9_-]*|/root)/(\.[^\s"']+)`)

// writesAPath reports whether a line is a command that puts something at a path.
// A comment that mentions one does not count.
func writesAPath(line string) bool {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return false
	}
	if i := strings.Index(t, " #"); i >= 0 {
		t = t[:i]
	}
	for _, verb := range []string{"install ", "mkdir ", "cp ", "chmod ", "chown ", "cat >", "tee "} {
		if strings.Contains(t, verb) {
			return true
		}
	}
	return false
}

// Every dot-path a seeder installs under a home directory must be one the agent
// runtime table names. A seeder may write fewer than the checker reads.
func TestSeedersWriteWhereTheAgentCheckerLooks(t *testing.T) {
	known := map[string]bool{}
	for _, rt := range agent.DefaultRuntimes() {
		for _, m := range rt.Markers {
			known[m] = true
		}
		if rt.Config != "" {
			known[rt.Config] = true
		}
		if rt.EnvFile != "" {
			known[rt.EnvFile] = true
		}
		for _, m := range rt.Modes {
			known[m.Rel] = true
		}
	}
	if len(known) == 0 {
		t.Fatal("the agent runtime table named no paths at all, so this test would pass vacuously")
	}

	for _, rel := range seeders {
		body := readRepoFile(t, rel)
		seen := 0
		for _, line := range strings.Split(body, "\n") {
			if !writesAPath(line) {
				continue
			}
			for _, m := range homeRelWrite.FindAllStringSubmatch(line, -1) {
				p := strings.TrimSuffix(m[1], "/")
				// Creating the parent directory of a known path is fine.
				if known[p] || slices.ContainsFunc(slices.Collect(maps.Keys(known)),
					func(k string) bool { return strings.HasPrefix(k, p+"/") }) {
					seen++
					continue
				}
				t.Errorf("%s installs ~/%s, which internal/check/agent does not scan; "+
					"the domain will report nothing found on a host seeded to have a runtime", rel, p)
			}
		}
		if seen == 0 {
			t.Errorf("%s: this test extracted no home-relative agent path at all. Either the "+
				"seeding moved or homeRelWrite stopped matching it; both make this test pass "+
				"while checking nothing", rel)
		}
	}
}

// seed.sh is destructive and its documentation invites people to run it.
func TestSeedScriptIsExecutableAndGuarded(t *testing.T) {
	rel := filepath.Join("scripts", "measure", "seed.sh")
	fi, err := os.Stat(filepath.Join(repoRoot(t), rel))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&0o111 == 0 {
		t.Errorf("%s is not executable, so the documented command does not run", rel)
	}
	body := readRepoFile(t, rel)
	if !strings.Contains(body, "--force") {
		t.Error("seed.sh has no --force, so its refusal to run on a real machine cannot be overridden " +
			"and somebody will delete the check instead")
	}
	for _, want := range []string{"/.dockerenv", "systemd-detect-virt"} {
		if !strings.Contains(body, want) {
			t.Errorf("seed.sh no longer tests for %s; the guard in front of an irreversible "+
				"script is the one thing here that must not silently weaken", want)
		}
	}
}

// The measured host must have a key for every registered agent config fix. A
// fixture without one publishes an axis that no fix can move.
func TestSeededAgentConfigExercisesTheRegisteredFixes(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "scripts", "measure", "fixtures", "seed", "openclaw.json"))
	if err != nil {
		t.Fatalf("read the seeded OpenClaw config: %v", err)
	}
	cfg, err := json5.Decode(raw)
	if err != nil {
		t.Fatalf("the seeded config does not parse: %v", err)
	}

	registry := fix.Default()
	seen := map[string]bool{}
	for _, rt := range agent.DefaultRuntimes() {
		if rt.Format != agent.FormatJSON5 {
			continue
		}
		for _, rule := range rt.Danger {
			if !registry.Has(rule.ID) || len(rule.Good) == 0 {
				continue
			}
			if _, ok := lookupDotted(cfg, rule.Key); ok {
				seen[rule.ID] = true
			}
		}
	}

	for _, rt := range agent.DefaultRuntimes() {
		if rt.Format != agent.FormatJSON5 {
			continue
		}
		for _, rule := range rt.Danger {
			if !registry.Has(rule.ID) || seen[rule.ID] {
				continue
			}
			t.Errorf("scripts/measure/fixtures/seed/openclaw.json sets no key for %s, which Hostveil can fix; "+
				"the measured host would never exercise that fix", rule.ID)
		}
	}
}

func TestDemoOpenClawConfigParses(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "demo", "seed", "openclaw.json"))
	if err != nil {
		t.Fatalf("read demo/seed/openclaw.json: %v", err)
	}
	if _, err := json5.Decode(raw); err != nil {
		t.Fatalf("demo/seed/openclaw.json does not parse: %v", err)
	}
}

func lookupDotted(m map[string]any, dotted string) (any, bool) {
	var cur any = m
	for _, part := range strings.Split(dotted, ".") {
		node, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		v, ok := node[part]
		if !ok {
			return nil, false
		}
		cur = v
	}
	return cur, true
}
