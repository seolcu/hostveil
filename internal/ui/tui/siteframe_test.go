package tui

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/textwidth"

	"github.com/seolcu/hostveil/internal/model"
)

// siteFramePath is the frame site/assets/tui.png was rendered from.
const siteFramePath = "testdata/site-frame.ans"

// TestSiteFrameIsCurrent holds the terminal frame published on the website to what
// the TUI draws. The PNG comes out of PIL and a font, neither pinned, so the frame
// it is rendered from is what gets compared.
//
// To regenerate both, after reviewing the diff this test prints, follow
// docs/DEVELOPMENT.md: TestSnapshotDump writes the frame and scripts/ansi2png.py
// renders it.
func TestSiteFrameIsCurrent(t *testing.T) {
	// Under RUNEWIDTH_EASTASIAN the layout is recomputed. The alignment sweep
	// and TestNoRowOverrunsItsColumn cover that mode.
	if textwidth.Of("█") > 1 {
		t.Skip("the committed frame is a narrow-mode capture; this mode composes a different one")
	}

	want, err := os.ReadFile(siteFramePath)
	if err != nil {
		t.Fatalf("read the committed frame: %v", err)
	}
	got := siteFrame(t)
	if got == string(want) {
		return
	}

	t.Errorf("the TUI no longer draws the frame site/assets/tui.png was made from.\n"+
		"The published screenshot is now showing something Hostveil does not do.\n\n"+
		"Regenerate both:\n"+
		"  HOSTVEIL_SNAPSHOT=%s go test ./internal/ui/tui -run TestSnapshotDump\n"+
		"  python3 scripts/ansi2png.py %s site/assets/tui.png\n\n%s",
		siteFramePath, siteFramePath, firstDifference(string(want), got))
}

// firstDifference reports the first line that differs, with the escape sequences
// made visible. A raw diff of two ANSI frames is unreadable.
func firstDifference(want, got string) string {
	wl, gl := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(wl) || i < len(gl); i++ {
		var w, g string
		if i < len(wl) {
			w = wl[i]
		}
		if i < len(gl) {
			g = gl[i]
		}
		if w == g {
			continue
		}
		return "first difference, line " + strconv.Itoa(i+1) + ":\n" +
			"  committed: " + visible(w) + "\n" +
			"  rendered:  " + visible(g)
	}
	return "the frames differ in length only"
}

// visible replaces the escape character and keeps the codes, because a changed
// colour is a real difference.
func visible(s string) string {
	return strings.ReplaceAll(s, "\x1b", "\\e")
}

// TestSiteFrameShowsWhatTheCaptionPromises holds the frame to the caption beside it
// on the interfaces page, which claims the severity mix and multi-select.
func TestSiteFrameShowsWhatTheCaptionPromises(t *testing.T) {
	frame := siteFrame(t)
	// Case-folded, because case is a styling choice.
	upper := strings.ToUpper(frame)
	for _, sev := range model.AllSeverities() {
		if !strings.Contains(upper, strings.ToUpper(sev.Abbr())) {
			t.Errorf("the published frame does not show the %s severity (%q), which the page's caption promises",
				sev, sev.Abbr())
		}
	}
	if !strings.Contains(frame, "marked") {
		t.Error("the published frame shows no multi-select, which the page's caption promises")
	}
}
