package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/seolcu/hostveil/internal/model"
)

// scanningModel is a scan part way through: a plan, some domains finished,
// one still working and one that never started.
func scanningModel(w, h int) *appModel {
	m := &appModel{mode: modeScanning, width: w, height: h, selected: map[string]bool{},
		status: "Scanning…"}
	m.scanPlan = []model.Source{
		model.SourceSSH, model.SourceFirewall, model.SourcePorts,
		model.SourceCompose, model.SourceCVE, model.SourceAgent,
	}
	m.scanState = map[model.Source]model.ScanState{}
	for _, ev := range []model.ScanEvent{
		{Source: model.SourceSSH, State: model.ScanRunning},
		{Source: model.SourceSSH, State: model.ScanDone},
		{Source: model.SourceFirewall, State: model.ScanRunning},
		{Source: model.SourceFirewall, State: model.ScanDone},
		{Source: model.SourcePorts, State: model.ScanRunning},
		{Source: model.SourcePorts, State: model.ScanDegraded},
		{Source: model.SourceCVE, State: model.ScanRunning},
	} {
		m.noteScanEvent(ev)
	}
	m.scanElapsed = 92 * time.Second
	return m
}

// The scan screen answers "how far in?", which needs the plan's denominator, and
// "is it hung, and on what?", which needs the working domain named.
func TestTheScanScreenAnswersHowFarInAndOnWhat(t *testing.T) {
	got := plain(scanningModel(96, 34).View().Content)

	for _, want := range []string{
		"3 of 6",    // the denominator, which only the plan can supply
		"1:32",      // elapsed, so a long wait is visibly a wait
		"scanning…", // and something is still working
		"partial",   // a degraded domain is not reported as done
		"waiting",   // a domain that has not started is on the screen already
		"Container", // ...by name, before it has said anything itself
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the scanning screen does not show %q:\n%s", want, got)
		}
	}
}

// Every domain the scan will run has a row from the first frame, including the
// queued ones.
func TestEveryPlannedDomainHasARowBeforeItStarts(t *testing.T) {
	m := scanningModel(96, 34)
	got := plain(m.View().Content)
	for _, src := range m.scanPlan {
		if !strings.Contains(got, src.Label()) {
			t.Errorf("%s is in the plan and not on the screen", src.Label())
		}
	}
}

// The screen gives no estimate of the time remaining. Nearly all of it is Trivy,
// whose duration depends on the images and on a database download, so any figure
// would be wrong for most of the wait.
func TestTheScanScreenDoesNotEstimateWhatItCannotKnow(t *testing.T) {
	got := strings.ToLower(plain(scanningModel(96, 34).View().Content))
	for _, phrase := range []string{"remaining", "eta", "left", "estimate", "about "} {
		if strings.Contains(got, phrase) {
			t.Errorf("the scanning screen says %q; the CVE domain's duration is not predictable and the figure would be wrong for most of the wait", phrase)
		}
	}
}

// The elapsed figure is stored by the ticker. A clock read inside View would make
// two renders of one state differ.
func TestTheScanScreenReadsTheClockThroughTheModel(t *testing.T) {
	m := scanningModel(96, 34)
	first := m.View().Content
	time.Sleep(2 * time.Millisecond)
	if second := m.View().Content; first != second {
		t.Error("two renders of one model differ, so something in the scanning screen is reading the clock")
	}

	before := m.scanElapsed
	m.scanStartedAt = time.Now().Add(-5 * time.Second)
	next, _ := m.Update(elapsedTickMsg{})
	if got := next.(*appModel).scanElapsed; got == before || got < 5*time.Second {
		t.Errorf("scanElapsed = %v after a tick, want at least 5s", got)
	}
}

// A tick that kept re-arming after the scan would redraw the findings list once a
// second for as long as the program ran.
func TestTheScanClockStopsWhenTheScanDoes(t *testing.T) {
	m := scanningModel(96, 34)
	m.mode = modeList
	if _, cmd := m.Update(elapsedTickMsg{}); cmd != nil {
		t.Error("the ticker re-armed after the scan finished")
	}
}

// With no engine to ask there is no plan, and the screen falls back to the status
// line.
func TestTheScanScreenStillRendersWithNoPlan(t *testing.T) {
	m := &appModel{mode: modeScanning, width: 96, height: 34, selected: map[string]bool{},
		status: "Scanning…"}
	if got := plain(m.View().Content); !strings.Contains(got, "Scanning…") {
		t.Errorf("a scan with no plan renders nothing:\n%s", got)
	}
	m.noteScanEvent(model.ScanEvent{Source: model.SourceSSH, State: model.ScanRunning})
	if got := plain(m.View().Content); !strings.Contains(got, model.SourceSSH.Label()) {
		t.Errorf("a domain that reported is not on the screen:\n%s", got)
	}
}
