package tui

import (
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

// Pressing f twice asks for two previews. The second one can arrive after y has
// started the fix, and must not offer to apply it again.
func TestALatePreviewDoesNotReplaceTheScreen(t *testing.T) {
	for _, mo := range []mode{modeApplying, modeMessage, modeScanning, modeExportPath, modeHistory} {
		m := modeModels(100, 30)["list"]
		m.mode = mo
		m.Update(previewMsg{finding: m.active[0], preview: m.preview})
		if m.mode != mo {
			t.Errorf("a preview arriving in mode %v switched to mode %v", mo, m.mode)
		}
	}
}

func TestALateHistoryDoesNotReplaceTheScreen(t *testing.T) {
	for _, mo := range []mode{modeApplying, modeMessage, modeScanning, modePreview} {
		m := modeModels(100, 30)["list"]
		m.mode = mo
		m.Update(historyMsg{checkpoints: []model.Checkpoint{{ID: "cp1"}}})
		if m.mode != mo {
			t.Errorf("a history arriving in mode %v switched to mode %v", mo, m.mode)
		}
	}
}

// Esc in the context editor goes back to the advice screen, which would be empty
// if the answer had been dropped.
func TestAdviceArrivingInTheContextEditorIsKept(t *testing.T) {
	m := engineModel(t, 100, 30)
	m.openAdvicePicker()
	m.keyAdvice("c")
	m.Update(advisedMsg{adv: model.Advice{Plain: "the advice"}})
	m.keyAIContext("esc", "")
	if m.mode != modeAdvice || m.advice.Plain != "the advice" {
		t.Errorf("mode %v, advice %q; want the advice screen with its answer", m.mode, m.advice.Plain)
	}
}
