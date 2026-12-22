package tui

import (
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

// modeModels builds one populated model per mode at the given size.
func modeModels(w, h int) map[string]*appModel {
	r := layoutReport()
	cps := []model.Checkpoint{
		{ID: "cp1", FindingID: "compose.ds018", Label: "Bind redis to loopback", Reversible: true,
			Files: []string{"/opt/stacks/cloud/docker-compose.yml"}, RestartService: "redis",
			Diff: "--- a\n+++ b\n-      - \"6379:6379\"\n+      - \"127.0.0.1:6379:6379\"\n"},
		{ID: "cp2", FindingID: "firewall.inactive", Label: "Enable ufw", Reversible: false},
	}
	preview := model.FixPreview{
		FindingID: "compose.ds018", Label: "Bind redis to loopback",
		Actions: []model.ActionPreview{
			{Index: 0, Label: "Publish on 127.0.0.1 only", Type: "edit", Path: "/opt/stacks/cloud/docker-compose.yml",
				Diff: "--- a\n+++ b\n-      - \"6379:6379\"\n+      - \"127.0.0.1:6379:6379\"\n"},
			{Index: 1, Label: "Remove the published port", Type: "exec",
				Warning:  "This recreates the container and there is no rollback checkpoint.",
				Commands: [][]string{{"docker", "compose", "up", "-d", "redis"}}},
		},
	}

	out := map[string]*appModel{}
	for md, name := range modeNames {
		m := &appModel{
			mode: md, width: w, height: h, report: r, selected: map[string]bool{},
			status: "Scanning…", checkpoints: cps, preview: preview,
			delta: model.Delta{Resolved: r.Findings[:1], New: r.Findings[1:2]},
		}
		m.rebuildActive()
		out[name] = m
	}
	return out
}

// modeNames is every mode. The test below fails when one is missing.
var modeNames = map[mode]string{
	modeScanning:        "scanning",
	modeList:            "list",
	modeDetail:          "detail",
	modePreview:         "preview",
	modeApplying:        "applying",
	modeMessage:         "message",
	modeHistory:         "history",
	modeRollbackConfirm: "rollback",
	modeForceConfirm:    "force",
	modeTheme:           "theme",
	modeExport:          "export",
	modeExportPath:      "exportpath",
	modeAdvice:          "advice",
	modeAIContext:       "aicontext",
}

// A mode added without a name here would be rendered by no frame test.
func TestEveryModeIsNamedForTheFrameTests(t *testing.T) {
	for md := mode(0); md < modeCount; md++ {
		if modeNames[md] == "" {
			t.Errorf("mode %d has no entry in modeNames, so no frame test builds it", md)
		}
	}
	if len(modeNames) != int(modeCount) {
		t.Errorf("modeNames has %d entries for %d modes", len(modeNames), modeCount)
	}
}

// The frame is exactly the terminal, in both axes, in every mode. One row too many
// scrolls the alt screen and one row too wide wraps in it.
func TestEveryModeFillsExactlyTheTerminal(t *testing.T) {
	sizes := []struct{ w, h int }{{200, 40}, {120, 34}, {100, 34}, {80, 24}, {60, 24}, {44, 20}}
	for _, sz := range sizes {
		for name, m := range modeModels(sz.w, sz.h) {
			lines := strings.Split(m.View().Content, "\n")
			if len(lines) != sz.h {
				t.Errorf("%s %dx%d: frame is %d lines, want %d", name, sz.w, sz.h, len(lines), sz.h)
			}
			for i, line := range lines {
				if got := visibleWidth(line); got > sz.w {
					t.Errorf("%s %dx%d: line %d is %d columns:\n  %q", name, sz.w, sz.h, i, got, line)
				}
			}
		}
	}
}

// The key hints live on the last row in every mode.
func TestFooterIsPinned(t *testing.T) {
	want := map[string]string{
		"scanning": "ctrl+c quit", "list": "q quit", "detail": "q list",
		"preview": "n cancel", "message": "continue", "history": "q list",
		"rollback": "n cancel", "theme": "esc cancel",
		"export": "esc cancel", "exportpath": "esc back",
		"advice": "esc back", "aicontext": "esc cancel",
	}
	for name, m := range modeModels(100, 34) {
		lines := strings.Split(m.View().Content, "\n")
		// Without styling, which splits the hints into escape sequences.
		last := plain(lines[len(lines)-1])
		if !strings.Contains(last, want[name]) {
			t.Errorf("%s: last row should end the key hints (%q), got %q", name, want[name], last)
		}
	}
}

// A model that has not seen a WindowSizeMsg has width and height 0, and still has
// to render.
func TestUnsetSizeRenders(t *testing.T) {
	for _, md := range []mode{modeScanning, modeList} {
		m := &appModel{mode: md}
		lines := strings.Split(m.View().Content, "\n")
		if len(lines) != fallbackHeight {
			t.Errorf("mode %v: unsized frame is %d lines, want %d", md, len(lines), fallbackHeight)
		}
		for _, line := range lines {
			if got := visibleWidth(line); got > fallbackWidth {
				t.Errorf("mode %v: unsized line is %d columns: %q", md, got, line)
			}
		}
	}
}

// The compact header is one row at every width.
func TestCompactHeaderIsOneRow(t *testing.T) {
	for _, w := range []int{200, 100, 80, 44, 20} {
		m := &appModel{mode: modeDetail, width: w, height: 30, report: layoutReport(), selected: map[string]bool{}}
		row := m.topRow("FIX PREVIEW")
		if strings.Contains(row, "\n") {
			t.Errorf("width=%d: compact header spans several rows: %q", w, row)
		}
		if got := visibleWidth(row); got > w {
			t.Errorf("width=%d: compact header is %d columns: %q", w, got, row)
		}
	}
}

// The after-fixes note is drawn whole or left out, never cut to "61 after f".
func TestHeadroomIsEitherWholeOrOmitted(t *testing.T) {
	drawn := false
	for _, w := range []int{44, 60, 80, 120} {
		m := modeModels(w, 24)["list"]
		m.report.Score.Overall, m.report.Score.AfterSafeFixes = 40, 61
		m.report.Score.Applicable = true
		first, _, _ := strings.Cut(plain(m.View().Content), "\n")
		drawn = drawn || strings.Contains(first, "after safe fixes")
		if strings.Contains(first, "after") && !strings.Contains(first, "after safe fixes") {
			t.Errorf("width=%d clips the headroom phrase: %q", w, first)
		}
	}
	if !drawn {
		t.Error("no width drew the note, so this checked nothing")
	}
}

// clip bounds a row that is already styled, so an escape sequence costs no columns.
func TestClipCountsCellsNotBytes(t *testing.T) {
	styled := "\x1b[38;2;255;0;0mhello\x1b[m world"
	got := clip(styled, 5)
	if visibleWidth(got) != 5 {
		t.Errorf("clip to 5 gave %d columns: %q", visibleWidth(got), got)
	}
	if !strings.HasSuffix(got, "\x1b[m") {
		t.Errorf("a cut through styled text must close the colour: %q", got)
	}
	if clip(styled, 100) != styled {
		t.Error("clip must return its input untouched when it already fits")
	}
	if clip(styled, 0) != "" {
		t.Error("clip to zero columns must render nothing")
	}
}

// A footer hint that is a sentence must not have its first word drawn as a key. One
// of them is the confirmation for overwriting a file rollback refused to touch.
func TestOnlyRealKeysAreHighlightedInTheFooter(t *testing.T) {
	m := modeModels(120, 30)["list"]

	for _, tc := range []struct {
		hint string
		keys []string // what must be accented
		not  []string // what must not
	}{
		{"↑/↓ move   enter details   f fix   space select", []string{"↑/↓", "enter", "f", "space"}, nil},
		{"press any key to continue", nil, []string{"press", "any"}},
		{"y overwrite anyway   any other key cancel", []string{"y"}, []string{"any"}},
		{"ctrl+c quit", []string{"ctrl+c"}, nil},
	} {
		got := m.styleHintLine(tc.hint)
		for _, k := range tc.keys {
			if !accented(m, got, k) {
				t.Errorf("%q: %q should be picked out as a key", tc.hint, k)
			}
		}
		for _, w := range tc.not {
			if accented(m, got, w) {
				t.Errorf("%q: %q was drawn as a key, and it is not one; the footer is "+
					"the only documentation these bindings have", tc.hint, w)
			}
		}
	}
}

// accented reports whether tok appears in rendered wearing the accent.
func accented(m *appModel, rendered, tok string) bool {
	return strings.Contains(rendered, m.sty().accent.Render(tok))
}

// The preview arrives while the list still takes keys, so the cursor can be on
// another finding by then. y must apply the fix that is on screen.
func TestApplyUsesThePreviewedFinding(t *testing.T) {
	m := modeModels(100, 30)["list"]
	if len(m.active) < 2 {
		t.Fatal("the fixture needs two findings")
	}
	m.active[0].Title, m.active[1].Title = "first", "second"
	first := m.active[0]
	m.cursor = 1
	m.Update(previewMsg{finding: first, preview: m.preview})
	m.keyPreview("y")
	if m.mode != modeApplying || m.applyLabel != first.Title {
		t.Errorf("applying %q (mode %v), want %q", m.applyLabel, m.mode, first.Title)
	}
}
