package docs

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The Go interfaces get these rules from model.ScoreAxis (Headroom, ValueText).
// The dashboard is JavaScript and keeps its own copy, so this reads it.
var dashboardRules = map[string]string{
	"the headroom is hidden when it would say nothing": `applicable === false || typeof after !== "number" || after <= score`,
	"a degraded axis keeps its marker":                 "`${ax.score}~`",
	"an axis that did not run says so":                 `if (!ax.applicable) return "N/A"`,
}

func TestTheDashboardKeepsTheRulesItCannotCallIntoGoFor(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "internal", "ui", "web", "assets", "app.js"))
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	src := string(b)
	for what, want := range dashboardRules {
		if !strings.Contains(src, want) {
			t.Errorf("app.js no longer states that %s (looked for %s).\n"+
				"The Go interfaces get this from model.ScoreAxis; app.js keeps its own copy.", what, want)
		}
	}
}

// SARIF is read by machines, which can compare the two numbers themselves, so it
// always carries the key even where the interfaces hide the figure.
func TestSARIFPublishesAfterFixesUnconditionally(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "internal", "clirender", "sarif.go"))
	if err != nil {
		t.Fatalf("read sarif.go: %v", err)
	}
	src := string(b)
	for _, want := range []string{`"after_fixes": ax.AfterFixes`, `"scoreAfterFixes": r.Score.AfterFixes`} {
		if !strings.Contains(src, want) {
			t.Errorf("SARIF no longer carries %s", want)
		}
	}
	if regexp.MustCompile(`if[^\n]*AfterFixes[^\n]*\{`).MatchString(src) {
		t.Error("SARIF now emits the after-fixes figure conditionally; a property bag should not hide a key")
	}
}
