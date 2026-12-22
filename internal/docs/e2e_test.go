package docs

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

// e2e.yml selects domains out of `scan --json` with jq by their state. A literal
// the model never writes matches no domain, and the workflow's check that a
// skipped domain is never scored passes without looking at one.
var e2eStateSelector = regexp.MustCompile(`\.state\s*==\s*("[^"]*"|[^\s)]+)`)

func TestE2ESelectsScanStatesByTheNameTheModelMarshals(t *testing.T) {
	wf := readRepoFile(t, filepath.Join(".github", "workflows", "e2e.yml"))

	matches := e2eStateSelector.FindAllStringSubmatch(withoutComments(wf), -1)
	if len(matches) == 0 {
		t.Fatal("e2e.yml no longer selects on .state; either the step was " +
			"removed or it was rewritten, and this pin is now testing nothing")
	}

	encoded := map[string]bool{}
	for _, s := range model.AllScanStates() {
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatalf("marshal %v: %v", s, err)
		}
		encoded[string(b)] = true
	}

	for _, m := range matches {
		literal := m[1]
		if !encoded[literal] {
			t.Errorf("e2e.yml selects `.state == %s`, which is not how any "+
				"ScanState marshals; the selection matches no domain and the "+
				"step passes without testing anything. Valid literals: %v",
				literal, slices.Collect(maps.Keys(encoded)))
		}
	}
}

// withoutComments drops whole-line comments, which start with # in both YAML and
// shell.
func withoutComments(s string) string {
	var kept []string
	for line := range strings.SplitSeq(s, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}
