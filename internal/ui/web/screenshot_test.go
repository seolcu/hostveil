package web

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/ui/theme"
	"github.com/seolcu/hostveil/internal/ui/uitest"
)

const stampPath = "testdata/web-shot.stamp"

// TestDashboardScreenshotStampIsCurrent hashes everything that decides what the
// published screenshot shows, because the test suite has no browser to draw it
// again. The failure names the input that moved. After re-taking the
// screenshot, update the stamp:
//
//	HOSTVEIL_UPDATE_STAMP=1 go test ./internal/ui/web -run TestDashboardScreenshotStampIsCurrent
func TestDashboardScreenshotStampIsCurrent(t *testing.T) {
	inputs := screenshotInputs(t)

	var b strings.Builder
	for _, in := range inputs {
		fmt.Fprintf(&b, "%s %s\n", in.digest, in.name)
	}
	current := b.String()

	if os.Getenv("HOSTVEIL_UPDATE_STAMP") != "" {
		if err := os.WriteFile(stampPath, []byte(current), 0o600); err != nil {
			t.Fatalf("write the stamp: %v", err)
		}
		t.Log("stamp updated; commit it beside the re-taken screenshot")
		return
	}

	recorded, err := os.ReadFile(stampPath)
	if err != nil {
		t.Fatalf("read the stamp: %v", err)
	}
	if string(recorded) == current {
		return
	}

	was := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(recorded)), "\n") {
		if digest, name, ok := strings.Cut(line, " "); ok {
			was[name] = digest
		}
	}
	var moved []string
	for _, in := range inputs {
		if old, ok := was[in.name]; !ok {
			moved = append(moved, in.name+" (new)")
		} else if old != in.digest {
			moved = append(moved, in.name)
		}
	}

	t.Errorf("site/assets/web.png is a picture of a dashboard that has since changed.\n"+
		"Changed: %s\n\n"+
		"Re-take it (docs/DEVELOPMENT.md has the command), then:\n"+
		"  HOSTVEIL_UPDATE_STAMP=1 go test ./internal/ui/web -run TestDashboardScreenshotStampIsCurrent",
		strings.Join(moved, ", "))
}

type screenshotInput struct{ name, digest string }

// screenshotInputs is everything that decides what the dashboard looks like:
// the embedded assets, the generated scripts and stylesheet, and the report.
func screenshotInputs(t *testing.T) []screenshotInput {
	t.Helper()
	// The fixture the picture is *of*, as well as the code that draws it.
	rep, err := json.Marshal(uitest.PublishedReport())
	if err != nil {
		t.Fatalf("encode the published fixture: %v", err)
	}

	out := []screenshotInput{
		{"fixture", digest(string(rep))},
		{"model.js", digest(modelJS())},
		{"themes.css", digest(theme.CSS(theme.Default().ID))},
		{"theme.js", digest(theme.JS(theme.Default().ID))},
	}
	for _, name := range []string{"index.html", "app.css", "app.js"} {
		b, err := assets.ReadFile("assets/" + name)
		if err != nil {
			t.Fatalf("read embedded %s: %v", name, err)
		}
		out = append(out, screenshotInput{name, digest(string(b))})
	}
	return out
}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:16]
}
