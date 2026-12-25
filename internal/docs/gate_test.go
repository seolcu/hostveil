package docs

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A local gate that lints with another version than CI passes while CI fails.
func TestTheLocalGatePinsWhatCIPins(t *testing.T) {
	gate := readRepoFile(t, filepath.Join("scripts", "gate.sh"))
	ci := readRepoFile(t, filepath.Join(".github", "workflows", "ci.yml"))

	local := regexp.MustCompile(`(?m)^LINT_VERSION=(\S+)$`).FindStringSubmatch(gate)
	remote := regexp.MustCompile(`golangci-lint-action@\S+\s+with:\s+version:\s+v(\S+)`).FindStringSubmatch(ci)
	if local == nil || remote == nil {
		t.Fatalf("could not read the golangci-lint version (gate.sh: %v, ci.yml: %v)", local != nil, remote != nil)
	}
	if local[1] != remote[1] {
		t.Errorf("scripts/gate.sh lints with golangci-lint %s; CI uses %s", local[1], remote[1])
	}

	vuln := regexp.MustCompile(`govulncheck@(v[0-9.]+)`)
	g, c := vuln.FindStringSubmatch(gate), vuln.FindStringSubmatch(ci)
	if g == nil || c == nil || g[1] != c[1] {
		t.Errorf("scripts/gate.sh and ci.yml pin different govulncheck versions: %v vs %v", g, c)
	}

	wide := regexp.MustCompile(`go test (?:-count=1 )?(\./internal/ui/[^\n]*)`)
	g, c = wide.FindStringSubmatch(gate), wide.FindStringSubmatch(ci)
	if g == nil || c == nil || g[1] != c[1] {
		t.Errorf("scripts/gate.sh and ci.yml run the double-width tests on different packages: %v vs %v", g, c)
	}
}

// GitHub runs a step with `bash -e` and no pipefail unless the step sets
// `shell: bash`, so a piped `go test` reports the exit code of the last command.
func TestPipedTestRunsKeepTheirExitCode(t *testing.T) {
	for _, name := range []string{"ci.yml", "nightly.yml"} {
		var wf struct {
			Jobs map[string]struct {
				Steps []struct {
					Name  string `yaml:"name"`
					Run   string `yaml:"run"`
					Shell string `yaml:"shell"`
				} `yaml:"steps"`
			} `yaml:"jobs"`
		}
		if err := yaml.Unmarshal([]byte(readRepoFile(t, filepath.Join(".github", "workflows", name))), &wf); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		piped := regexp.MustCompile(`(?m)^\s*go test [^\n]*[^|]\|[^|]`)
		tests := 0
		for _, job := range wf.Jobs {
			for _, step := range job.Steps {
				if strings.Contains(step.Run, "go test ") {
					tests++
				}
				if piped.MatchString(step.Run) && step.Shell != "bash" && !strings.Contains(step.Run, "pipefail") {
					t.Errorf("%s: step %q pipes go test without pipefail, so a failing test passes", name, step.Name)
				}
			}
		}
		if tests == 0 {
			t.Errorf("%s has no step that runs go test, so this test checks nothing", name)
		}
	}
}
