package tui

import (
	"context"
	"testing"
	"time"

	"github.com/seolcu/hostveil/internal/ai"
	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/core"
	"github.com/seolcu/hostveil/internal/history"
)

// silentAI never answers its probe, like a provider behind a firewall that drops
// packets.
type silentAI struct{ ai.Noop }

func (silentAI) Available(ctx context.Context) bool {
	<-ctx.Done()
	return false
}

func TestASilentAIProviderDoesNotDelayStartup(t *testing.T) {
	engine := core.New(core.Config{Registry: check.NewRegistry(), Store: history.NewStore(t.TempDir()), AI: silentAI{}})
	start := time.Now()
	New(context.Background(), engine, Opts{}).Init()
	if d := time.Since(start); d > time.Second {
		t.Errorf("the first screen waited %v for the AI provider", d)
	}
}

func TestTheAIProbeResultReachesTheModel(t *testing.T) {
	m := &appModel{mode: modeScanning}
	m.Update(aiProbedMsg{ok: true})
	if !m.aiOK {
		t.Error("the provider answered, so Explain with AI should be offered")
	}
}
