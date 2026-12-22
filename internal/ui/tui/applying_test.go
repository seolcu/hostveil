package tui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/seolcu/hostveil/internal/model"
)

// previewModel is a fix preview open on one finding, ready for y/n.
func previewModel(w, h int) *appModel {
	f := model.NewFinding("compose.ds018", "Datastore exposed", model.SeverityHigh,
		model.SourceCompose, model.RemediationAuto, model.WithService("cache"))
	return &appModel{
		mode: modePreview, width: w, height: h, selected: map[string]bool{},
		active: []model.Finding{f}, previewed: f,
		preview: model.FixPreview{FindingID: f.ID, Label: f.Title},
	}
}

// Confirming a fix shows the applying screen before the engine answers. A Review
// fix can re-check its whole domain, which takes minutes for cve.*.
func TestConfirmingAFixEntersApplyingImmediately(t *testing.T) {
	m := tea.Model(previewModel(96, 34))

	next, cmd := m.Update(tea.KeyPressMsg(tea.Key{Text: "y"}))
	am := next.(*appModel)

	if am.mode != modeApplying {
		t.Fatalf("mode after y = %v, want modeApplying", am.mode)
	}
	if am.applyLabel == "" {
		t.Error("applyLabel is empty; the applying screen would name nothing")
	}
	if am.applyStartedAt.IsZero() {
		t.Error("applyStartedAt was never set")
	}
	if cmd == nil {
		t.Fatal("y should issue a command batching the apply with a ticker")
	}
	if _, ok := cmd().(tea.BatchMsg); !ok {
		t.Error("y's command should batch the apply together with a ticker")
	}

	// Before appliedMsg arrives.
	if view := am.View().Content; !strings.Contains(view, "APPLYING") {
		t.Errorf("view after y does not show the applying screen:\n%s", view)
	}
}

// The clock ticks while modeApplying is showing and stops re-arming once the model
// leaves it.
func TestTheApplyClockTicksAndStops(t *testing.T) {
	m := &appModel{mode: modeApplying, applyLabel: "Datastore exposed", width: 96, height: 34}
	m.applyStartedAt = time.Now().Add(-5 * time.Second)

	next, cmd := m.Update(elapsedTickMsg{})
	am := next.(*appModel)
	if am.applyElapsed < 5*time.Second {
		t.Errorf("applyElapsed = %v after a tick, want at least 5s", am.applyElapsed)
	}
	if cmd == nil {
		t.Error("the ticker should re-arm while still applying")
	}

	am.mode = modeMessage
	if _, cmd := am.Update(elapsedTickMsg{}); cmd != nil {
		t.Error("the ticker re-armed after the apply finished")
	}
}
