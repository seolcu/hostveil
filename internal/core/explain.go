package core

import (
	"context"
	"strings"

	"github.com/seolcu/hostveil/internal/ai"
	"github.com/seolcu/hostveil/internal/model"
)

// aiUnreachable is the note shown in place of an AI answer.
const aiUnreachable = "no AI provider is reachable (check HOSTVEIL_AI_PROVIDER and its settings)"

// Explain returns a plain-language explanation of a finding. Plain always comes
// from the finding itself. With useAI and a reachable provider, an advisory AI
// explanation is added.
func (e *Engine) Explain(ctx context.Context, f model.Finding, useAI bool) model.Explanation {
	exp := model.Explanation{Plain: plainExplanation(f)}
	if !useAI {
		return exp
	}
	if e.ai == nil || !e.ai.Available(ctx) {
		exp.AIError = aiUnreachable
		return exp
	}
	text, err := e.ai.Explain(ctx, f, e.AIContext())
	if err != nil {
		exp.AIError = err.Error()
		return exp
	}
	exp.AI = strings.TrimSpace(text)
	return exp
}

// AIContext returns the operator's saved description of this host, which AI
// prompts include. It is empty when none has been set.
func (e *Engine) AIContext() string { return ai.LoadContext(e.store.Dir()) }

// AIAvailable reports whether the advisory AI provider answers. It is false
// with ai.Noop, and with a configured provider nobody can reach.
func (e *Engine) AIAvailable(ctx context.Context) bool { return e.ai.Available(ctx) }

// SetAIContext saves the host description, or clears it when text is empty.
func (e *Engine) SetAIContext(text string) error { return ai.SaveContext(e.store.Dir(), text) }

// plainExplanation renders the explanation from the finding's own fields.
func plainExplanation(f model.Finding) string {
	var b strings.Builder
	b.WriteString(f.Title)
	b.WriteString(" (severity: " + f.Severity.String())
	if f.Service != "" {
		b.WriteString(", service: " + f.Service)
	}
	b.WriteString(")\n\n")
	if f.Description != "" {
		b.WriteString(f.Description + "\n\n")
	}
	if f.HowToFix != "" {
		b.WriteString("How to fix: " + f.HowToFix)
	}
	// Last, so that it does not bury the instructions.
	if f.WhyNoFix != "" {
		b.WriteString("\n\nWhy there is no automatic fix: " + f.WhyNoFix)
	}
	return strings.TrimSpace(b.String())
}
