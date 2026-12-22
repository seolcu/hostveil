package ai

import (
	"context"
	"fmt"

	"github.com/seolcu/hostveil/internal/model"
)

// FromEnv builds the Explainer selected by HOSTVEIL_AI_PROVIDER: "ollama" (the
// default, local), "anthropic" (the Claude API), or "openai" (any vendor with an
// OpenAI-compatible API).
func FromEnv() Explainer {
	switch p := envOr("HOSTVEIL_AI_PROVIDER", "ollama"); p {
	case "ollama":
		return NewOllama()
	case "anthropic":
		return NewAnthropic()
	case "openai":
		return NewOpenAICompat()
	default:
		return unknownProvider{name: p}
	}
}

// unknownProvider reports itself Available so the engine calls Explain and shows
// which value was wrong. Otherwise a typo would read as an unreachable server.
type unknownProvider struct{ name string }

func (unknownProvider) Available(context.Context) bool { return true }

func (u unknownProvider) Explain(context.Context, model.Finding, string) (string, error) {
	return "", fmt.Errorf("unknown HOSTVEIL_AI_PROVIDER %q (want ollama, anthropic, or openai)", u.name)
}

func (u unknownProvider) Advise(context.Context, []model.Finding, string) (string, error) {
	return "", fmt.Errorf("unknown HOSTVEIL_AI_PROVIDER %q (want ollama, anthropic, or openai)", u.name)
}
