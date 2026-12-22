package tui

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/textwidth"
)

// visibleWidth is the rendered column count of a line, ignoring ANSI colour.
func visibleWidth(s string) int { return textwidth.Of(plain(s)) }

// layoutReport has every domain, as a real host's report does. It is derived from
// AllSources so a new domain widens the strip under test.
func layoutReport() model.Report {
	axes := []model.ScoreAxis{}
	for _, src := range model.AllSources() {
		axes = append(axes, model.ScoreAxis{
			ID: src.String(), Label: src.Label(), Source: src, Applicable: true, Score: 42,
		})
	}
	axes[2].Applicable = false // an N/A axis
	axes[4].Degraded = true    // and a degraded one
	// Far more findings than fit any viewport under test, or the content would
	// bound the frame and hide a wrong row reservation.
	var fs []model.Finding
	for i := 0; i < 60; i++ {
		fs = append(fs, model.NewFinding("cve.outdated-image",
			"Image has vulnerabilities with published fixes", model.SeverityHigh,
			model.SourceCompose, model.RemediationAuto,
			model.WithService(fmt.Sprintf("cloud/nextcloud-%d", i))))
	}
	return model.Report{Findings: fs, Score: model.ScoreBreakdown{Overall: 42, Axes: axes}}
}

// The frame must fit the terminal it is drawn into. In alt-screen mode a wider line
// wraps and pushes every row below it off the bottom.
func TestFrameFitsTerminalWidth(t *testing.T) {
	r := layoutReport()
	for _, w := range []int{200, 120, 100, 80, 72, 60, 50, 44} {
		m := &appModel{
			mode: modeList, width: w, height: 30,
			report: r, selected: map[string]bool{},
			delta: model.Delta{Resolved: r.Findings[:1], New: r.Findings[1:2]},
		}
		m.active = m.report.Select(m.filter)
		for _, line := range strings.Split(m.View().Content, "\n") {
			if got := visibleWidth(line); got > w {
				t.Errorf("width=%d: line is %d columns:\n  %q", w, got, line)
			}
		}
	}
}

// The frame is exactly as tall as the terminal: shorter leaves the footer
// floating, and a trailing newline scrolls the alt screen by one.
func TestFrameFitsTerminalHeight(t *testing.T) {
	r := layoutReport()
	for _, w := range []int{120, 80, 60, 44} {
		for _, h := range []int{40, 30, 24, 20} {
			for _, withDelta := range []bool{false, true} {
				m := &appModel{
					mode: modeList, width: w, height: h,
					report: r, selected: map[string]bool{},
				}
				if withDelta {
					m.delta = model.Delta{Resolved: r.Findings[:1]}
				}
				m.active = m.report.Select(m.filter)
				got := strings.Count(m.View().Content, "\n") + 1
				if got != h {
					t.Errorf("%dx%d delta=%v: frame is %d lines, want %d", w, h, withDelta, got, h)
				}
			}
		}
	}
}

// The preview warning is the one place a fix says what it cannot undo, so it must
// wrap. Clipped, an exec action's warning loses the reason there is no rollback.
func TestPreviewAndHistoryFitTerminalWidth(t *testing.T) {
	longWarn := "This recreates the container: the service goes down briefly and comes " +
		"back on a different image. There is no rollback checkpoint: exec fixes are " +
		"not file-backed, so Hostveil cannot undo this."

	preview := &appModel{
		mode: modePreview, width: 80, height: 30, selected: map[string]bool{},
		preview: model.FixPreview{
			Label: "Update the image for nextcloud",
			Actions: []model.ActionPreview{
				{Index: 0, Label: "Pull the new image and recreate nextcloud now", Warning: longWarn,
					Type: "exec", Commands: [][]string{{"docker", "compose", "-f", "/opt/stacks/cloud/docker-compose.yml", "pull", "nextcloud"}}},
				{Index: 1, Label: "Download only", Warning: longWarn, Type: "exec",
					Commands: [][]string{{"docker", "compose", "pull", "nextcloud"}}},
			},
		},
	}

	cps := make([]model.Checkpoint, 20)
	for i := range cps {
		cps[i] = model.Checkpoint{
			ID: "cp", FindingID: "compose.ds018", Label: "Bind redis to loopback", Reversible: true,
		}
	}
	history := &appModel{mode: modeHistory, width: 72, height: 20, checkpoints: cps, report: layoutReport(), selected: map[string]bool{}}

	for name, m := range map[string]*appModel{"preview": preview, "history": history} {
		content := m.View().Content
		for _, line := range strings.Split(content, "\n") {
			if got := visibleWidth(line); got > m.width {
				t.Errorf("%s width=%d: line is %d columns:\n  %q", name, m.width, got, line)
			}
		}
		if got := strings.Count(content, "\n") + 1; got != m.height {
			t.Errorf("%s height=%d: frame is %d lines", name, m.height, got)
		}
	}
}

var ansiSeq = regexp.MustCompile("\x1b\\[[0-9;]*m")

// The theme picker has the widest fixed-width row in the interface, a padded name
// and a five-color swatch. The swatch is dropped whole when it does not fit.
func TestThemePickerFitsTerminalWidth(t *testing.T) {
	for _, w := range []int{120, 80, 72, 60, 44, 30, 20} {
		m := &appModel{mode: modeTheme, width: w, height: 30, report: layoutReport(), selected: map[string]bool{}}
		m.openThemePicker()
		for _, line := range strings.Split(m.View().Content, "\n") {
			if got := visibleWidth(line); got > w {
				t.Errorf("width=%d: line is %d columns:\n  %q", w, got, line)
			}
		}
	}
}

// When rows run short the rail gives up the gaps between domains before a domain.
func TestTheRailSpendsRowsOnGapsOnlyAfterItHasEveryDomain(t *testing.T) {
	m := modeModels(150, 60)["list"]
	n := len(m.report.Score.Axes)
	if n < 3 {
		t.Fatalf("the fixture has %d axes; this test needs a few", n)
	}
	countDomains := func(rows []string) int {
		seen := 0
		for _, r := range rows {
			// a domain row is the one carrying a meter or an N/A value
			if strings.Contains(plain(r), "░") || strings.Contains(plain(r), "N/A") {
				seen++
			}
		}
		return seen
	}

	roomy := m.railRows(24, 3*n+4)
	if countDomains(roomy) != n {
		t.Fatalf("with room to spare the rail showed %d of %d domains", countDomains(roomy), n)
	}
	if !slices.Contains(roomy, "") {
		t.Error("with a row per domain to spare the rail still has no gap between " +
			"blocks; the indent alone is what was called hard to read")
	}

	// One row short of the gaps: every domain survives.
	tight := m.railRows(24, 3*n-1)
	if got := countDomains(tight); got != n {
		t.Errorf("at one row below airy the rail dropped to %d of %d domains; the "+
			"gaps are the decoration and the domains are the content", got, n)
	}
	if slices.Contains(tight, "") {
		t.Error("the rail kept its gaps at a budget that cannot afford them")
	}
}
