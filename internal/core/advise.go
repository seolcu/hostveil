package core

import (
	"context"
	"fmt"
	"strings"

	"github.com/seolcu/hostveil/internal/model"
)

// fixableActive is what Advise judges: active findings that have a fix to weigh.
func fixableActive(findings []model.Finding) []model.Finding {
	var out []model.Finding
	for _, f := range findings {
		if f.Active() && f.IsFixable() {
			out = append(out, f)
		}
	}
	model.SortFindings(out)
	return out
}

// plainAdvice renders the deterministic listing every Advise call carries: the
// benefit and side effect of each fixable finding's fix.
func plainAdvice(findings []model.Finding) string {
	if len(findings) == 0 {
		return "No active findings have a registered fix right now."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d finding(s) with a registered fix, and their trade-off:\n\n", len(findings))
	for _, f := range findings {
		fmt.Fprintf(&b, "[%s] %s", strings.ToUpper(f.Severity.String()), f.Title)
		if f.Service != "" {
			fmt.Fprintf(&b, " (%s)", f.Service)
		}
		b.WriteString("\n")
		if f.FixBenefit != "" {
			fmt.Fprintf(&b, "  Benefit: %s\n", f.FixBenefit)
		}
		if f.FixSideEffect != "" {
			fmt.Fprintf(&b, "  Side effect: %s\n", f.FixSideEffect)
		}
		b.WriteString("\n")
	}
	return strings.TrimSpace(b.String())
}

// Advise judges which of these findings' fixes make sense on this host, using
// the operator's saved description of it (AIContext). The caller supplies the
// findings from the report it is showing.
func (e *Engine) Advise(ctx context.Context, findings []model.Finding, useAI bool) model.Advice {
	fixable := fixableActive(findings)
	adv := model.Advice{Plain: plainAdvice(fixable)}
	if !useAI || len(fixable) == 0 {
		return adv
	}
	if e.ai == nil || !e.ai.Available(ctx) {
		adv.AIError = "no AI provider is reachable (check HOSTVEIL_AI_PROVIDER and its credentials)"
		return adv
	}
	text, err := e.ai.Advise(ctx, fixable, e.AIContext())
	if err != nil {
		adv.AIError = err.Error()
		return adv
	}
	adv.AI = strings.TrimSpace(text)
	return adv
}
