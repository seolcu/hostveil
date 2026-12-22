package docs

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// nolintDirective matches the linter names a suppression comment lists. An
// example written out here would be found by the test.
var nolintDirective = regexp.MustCompile(`//nolint:([a-z0-9,]+)`)

// nolintlint reports a directive an enabled linter has no use for, but it cannot
// see one that names a disabled linter.
func TestEveryNolintNamesALinterThatRuns(t *testing.T) {
	cfg, err := os.ReadFile(filepath.Join(repoRoot(t), ".golangci.yaml"))
	if err != nil {
		t.Fatalf("read .golangci.yaml: %v", err)
	}
	var parsed struct {
		Linters struct {
			Enable []string `yaml:"enable"`
		} `yaml:"linters"`
	}
	if err := yaml.Unmarshal(cfg, &parsed); err != nil {
		t.Fatalf("parse .golangci.yaml: %v", err)
	}
	enabled := map[string]bool{}
	for _, name := range parsed.Linters.Enable {
		enabled[name] = true
	}
	if len(enabled) == 0 {
		t.Fatal("no linters parsed out of .golangci.yaml; this check would pass vacuously")
	}

	root := repoRoot(t)
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		b, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		for i, line := range strings.Split(string(b), "\n") {
			for _, m := range nolintDirective.FindAllStringSubmatch(line, -1) {
				for _, name := range strings.Split(m[1], ",") {
					if !enabled[name] {
						t.Errorf("%s:%d suppresses %q, which .golangci.yaml does not enable; "+
							"the directive silences nothing and reads as a considered exemption",
							rel, i+1, name)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
