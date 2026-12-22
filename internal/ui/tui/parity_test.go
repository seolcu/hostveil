package tui

import (
	"errors"
	"strings"
	"testing"

	// internal/history builds the exact error the engine returns when it
	// declines a rollback. The layering test scans production files only.
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
)

// The scan screen names the domains still working, which is how a user tells a slow
// scan from a hung one.
func TestScanProgressNamesTheDomainsStillWorking(t *testing.T) {
	m := &appModel{mode: modeScanning, width: 100, height: 24, selected: map[string]bool{}}
	m.scanRunning = map[model.Source]bool{}

	m.noteScanEvent(model.ScanEvent{Source: model.SourceCVE, State: model.ScanRunning})
	m.noteScanEvent(model.ScanEvent{Source: model.SourceSSH, State: model.ScanRunning})
	if !strings.Contains(m.status, model.SourceCVE.Label()) ||
		!strings.Contains(m.status, model.SourceSSH.Label()) {
		t.Errorf("status does not name the running domains: %q", m.status)
	}

	// Skipped and Degraded are outcomes too, so they finish a domain.
	m.noteScanEvent(model.ScanEvent{Source: model.SourceSSH, State: model.ScanDone})
	if strings.Contains(m.status, model.SourceSSH.Label()) {
		t.Errorf("a finished domain is still listed as running: %q", m.status)
	}
	if !strings.Contains(m.status, "1 done") {
		t.Errorf("status does not report progress: %q", m.status)
	}

	m.noteScanEvent(model.ScanEvent{Source: model.SourceCVE, State: model.ScanSkipped})
	if m.scanDone != 2 {
		t.Errorf("scanDone = %d, want 2; a skipped domain still finished", m.scanDone)
	}
	if strings.Contains(m.status, ",") {
		t.Errorf("nothing is running, so nothing should be listed: %q", m.status)
	}
}

// The wiring as well as the fold: an event has to reach the model through Update.
func TestScanProgressReachesTheModelThroughUpdate(t *testing.T) {
	m := &appModel{mode: modeScanning, width: 100, height: 24, selected: map[string]bool{}}
	m.scanCh = make(chan model.ScanEvent, 1)

	m.Update(scanProgressMsg{event: model.ScanEvent{Source: model.SourceCVE, State: model.ScanRunning}})
	if !strings.Contains(m.status, model.SourceCVE.Label()) {
		t.Errorf("an event through Update did not reach the status line: %q", m.status)
	}
	if !strings.Contains(m.View().Content, model.SourceCVE.Label()) {
		t.Errorf("the scanning screen does not show it:\n%s", m.View().Content)
	}

	// Progress that lands after the report must not overwrite the list.
	m.mode = modeList
	before := m.status
	m.Update(scanProgressMsg{event: model.ScanEvent{Source: model.SourceSSH, State: model.ScanRunning}})
	if m.status != before {
		t.Errorf("a late event rewrote the status after the scan finished: %q", m.status)
	}
}

// Map iteration order would change the line on every redraw.
func TestScanProgressIsStablyOrdered(t *testing.T) {
	build := func() string {
		m := &appModel{mode: modeScanning, scanRunning: map[model.Source]bool{}}
		for _, s := range model.AllSources() {
			m.noteScanEvent(model.ScanEvent{Source: s, State: model.ScanRunning})
		}
		return m.status
	}
	first := build()
	for i := 0; i < 20; i++ {
		if got := build(); got != first {
			t.Fatalf("status is not stable across renders:\n %q\n %q", first, got)
		}
	}
}

// The engine declines a rollback when the file changed after Hostveil wrote it. The
// TUI has to offer the override, as the CLI does with --force.
func TestDeclinedRollbackOffersToForce(t *testing.T) {
	m := &appModel{mode: modeHistory, width: 100, height: 24, selected: map[string]bool{},
		checkpoints: []model.Checkpoint{{ID: "cp1", Label: "Bind redis to loopback",
			Files: []string{"/opt/stacks/cloud/docker-compose.yml"}, Reversible: true}}}

	m.Update(rolledBackMsg{err: &history.ExternalEditError{CheckpointID: "cp1", Path: "/opt/stacks/cloud/docker-compose.yml"}})
	if m.mode != modeForceConfirm {
		t.Fatalf("mode = %v, want modeForceConfirm; a decline must offer the override", m.mode)
	}

	// The operator has to be told both that the file changed and that forcing
	// cannot be undone.
	body := strings.Join(strings.Fields(plain(m.View().Content)), " ")
	for _, want := range []string{"discard those edits", "cannot be undone"} {
		if !strings.Contains(body, want) {
			t.Errorf("the declined screen does not say %q:\n%s", want, body)
		}
	}
	if !strings.Contains(body, "/opt/stacks/cloud/docker-compose.yml") {
		t.Errorf("the declined screen does not name the file it would overwrite:\n%s", body)
	}
}

// Forcing is destructive and one-way, so only an explicit yes may do it.
func TestForceConfirmTakesOnlyAnExplicitYes(t *testing.T) {
	for _, key := range []string{"n", "esc", "q", "enter", " "} {
		m := &appModel{mode: modeForceConfirm, selected: map[string]bool{},
			checkpoints: []model.Checkpoint{{ID: "cp1", Reversible: true}}}
		if _, cmd := m.keyForceConfirm(key); cmd != nil {
			t.Errorf("key %q issued a command; only \"y\" may force", key)
		}
		if m.mode != modeList {
			t.Errorf("key %q left mode = %v, want modeList", key, m.mode)
		}
	}

	m := &appModel{mode: modeForceConfirm, selected: map[string]bool{},
		checkpoints: []model.Checkpoint{{ID: "cp1", Reversible: true}}}
	if _, cmd := m.keyForceConfirm("y"); cmd == nil {
		t.Error(`"y" did not issue the force rollback`)
	}
}

// Only the engine's declined-because-edited answer opens the override.
func TestOrdinaryRollbackFailureDoesNotOfferToForce(t *testing.T) {
	m := &appModel{mode: modeHistory, width: 100, height: 24, selected: map[string]bool{},
		checkpoints: []model.Checkpoint{{ID: "cp1", Reversible: true}}}
	m.Update(rolledBackMsg{err: errors.New("checkpoint cp1 has no backed-up files to restore")})
	if m.mode == modeForceConfirm {
		t.Error("a plain failure offered the destructive override")
	}
	if m.mode != modeMessage {
		t.Errorf("mode = %v, want modeMessage", m.mode)
	}
}

// The history screen shows whether the listed fixes helped.
func TestHistoryScreenShowsTheScoreTrend(t *testing.T) {
	m := &appModel{mode: modeHistory, width: 100, height: 24, selected: map[string]bool{},
		checkpoints: []model.Checkpoint{{ID: "cp1", Label: "Bind redis to loopback", Reversible: true}},
		trend: []model.ScorePoint{
			{Overall: 42, Applicable: true},
			{Overall: 58, Applicable: true},
			{Overall: 71, Applicable: true},
		}}

	body := m.View().Content
	// The dashboard's /api/trend makes the same call, so both draw one shape.
	if want := model.Sparkline(m.trend); !strings.Contains(plain(body), want) {
		t.Errorf("the history screen does not draw model.Sparkline(%q):\n%s", want, body)
	}
	strip := plain(body)
	for _, want := range []string{"42", "71"} {
		if !strings.Contains(strip, want) {
			t.Errorf("the trend line does not carry the score %s:\n%s", want, strip)
		}
	}
}

// One point shows no trend.
func TestNoTrendLineForASingleScan(t *testing.T) {
	for _, trend := range [][]model.ScorePoint{nil, {{Overall: 42, Applicable: true}}} {
		m := &appModel{mode: modeHistory, width: 100, height: 24, selected: map[string]bool{},
			checkpoints: []model.Checkpoint{{ID: "cp1", Reversible: true}}, trend: trend}
		if got := m.trendLine(); got != "" {
			t.Errorf("%d point(s) drew a trend line: %q", len(trend), got)
		}
	}
}

// The trend is shed first on a short terminal: a checkpoint that cannot be read is
// more urgent. The frame stays exactly as tall as the terminal.
func TestTrendIsSheddableOnAShortTerminal(t *testing.T) {
	trend := []model.ScorePoint{{Overall: 42, Applicable: true}, {Overall: 71, Applicable: true}}
	cps := make([]model.Checkpoint, 8)
	for i := range cps {
		cps[i] = model.Checkpoint{ID: "cp", Label: "Bind redis to loopback", Reversible: true}
	}
	for _, h := range []int{24, 16, 12, 10, 8, 7, 6} {
		m := &appModel{mode: modeHistory, width: 80, height: h, selected: map[string]bool{},
			checkpoints: cps, trend: trend, historyWarning: "one checkpoint could not be read"}
		content := m.View().Content
		if got := strings.Count(content, "\n") + 1; got != h {
			t.Errorf("height=%d: frame is %d lines", h, got)
		}
		for _, line := range strings.Split(content, "\n") {
			if got := visibleWidth(line); got > 80 {
				t.Errorf("height=%d: line is %d columns:\n  %q", h, got, line)
			}
		}
	}
}
