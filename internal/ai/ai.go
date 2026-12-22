// Package ai provides optional, advisory explanations of findings. Detection,
// scoring and fixes work without it, and nothing it returns drives an action. The
// default backend is a local Ollama, so nothing leaves the host unless the
// operator names another provider (see FromEnv).
package ai

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/seolcu/hostveil/internal/model"
)

// Explainer turns findings into advisory text. siteContext is the operator's own
// description of this host (LoadContext), or "" when none is set.
type Explainer interface {
	// Available reports whether the provider can be reached right now.
	Available(ctx context.Context) bool
	// Explain returns an advisory explanation for one finding.
	Explain(ctx context.Context, f model.Finding, siteContext string) (string, error)
	// Advise judges a set of findings at once: which fixes make sense on this
	// host.
	Advise(ctx context.Context, findings []model.Finding, siteContext string) (string, error)
}

// Noop is the provider used when AI is disabled.
type Noop struct{}

// Available always reports false.
func (Noop) Available(context.Context) bool { return false }

// Explain returns an empty explanation.
func (Noop) Explain(context.Context, model.Finding, string) (string, error) { return "", nil }

// Advise returns an empty verdict.
func (Noop) Advise(context.Context, []model.Finding, string) (string, error) { return "", nil }

// buildPrompt composes the prompt for one finding. It sends only the title,
// description, suggested fix, service and the fix's Benefit and SideEffect.
// Evidence is never sent, because it can hold secrets and paths.
func buildPrompt(f model.Finding, siteContext string) string {
	var b strings.Builder
	b.WriteString("You are a friendly security assistant helping someone who self-hosts on Linux but is not a security expert. ")
	b.WriteString("Explain the following finding in plain language: what it means, why it matters, and briefly how to fix it. ")
	b.WriteString("Keep it under 120 words. Avoid jargon.\n\n")
	fmt.Fprintf(&b, "Finding: %s\n", f.Title)
	if f.Service != "" {
		fmt.Fprintf(&b, "Affected service: %s\n", f.Service)
	}
	if f.Description != "" {
		fmt.Fprintf(&b, "Details: %s\n", f.Description)
	}
	if f.HowToFix != "" {
		fmt.Fprintf(&b, "Suggested fix: %s\n", f.HowToFix)
	}
	if f.FixBenefit != "" {
		fmt.Fprintf(&b, "Applying the fix gets you: %s\n", f.FixBenefit)
	}
	if f.FixSideEffect != "" {
		fmt.Fprintf(&b, "Applying the fix costs: %s\n", f.FixSideEffect)
	}
	if siteContext != "" {
		fmt.Fprintf(&b, "\nThe operator describes this host as: %q\n", siteContext)
		b.WriteString("Given that, end your answer with one short sentence starting with \"For this host:\" " +
			"judging whether applying the fix makes sense here or is worth reconsidering.\n")
	}
	return b.String()
}

// buildAdvisePrompt composes the prompt for a list of findings, with the same
// rule about evidence as buildPrompt.
func buildAdvisePrompt(findings []model.Finding, siteContext string) string {
	var b strings.Builder
	b.WriteString("You are a friendly security assistant helping someone who self-hosts on Linux but is not a security expert. ")
	b.WriteString("Below is a list of security findings Hostveil can fix, and what applying each fix would get them and cost them.\n")
	if siteContext != "" {
		fmt.Fprintf(&b, "The operator describes this host as: %q. ", siteContext)
		b.WriteString("For each finding, give a one-line verdict (Apply, Skip, or Depends) and one short reason tailored to that description.\n")
	} else {
		b.WriteString("No description of the host was given, so judge generally: call out any fix whose cost looks like it could plausibly outweigh its benefit on an average self-hosted server, and say the rest look fine to apply.\n")
	}
	b.WriteString("Keep the whole answer under 500 words, one line per finding, no preamble.\n\n")
	for i, f := range findings {
		fmt.Fprintf(&b, "%d. %s", i+1, f.Title)
		if f.Service != "" {
			fmt.Fprintf(&b, " (%s)", f.Service)
		}
		b.WriteString("\n")
		if f.FixBenefit != "" {
			fmt.Fprintf(&b, "   Benefit: %s\n", f.FixBenefit)
		}
		if f.FixSideEffect != "" {
			fmt.Fprintf(&b, "   Side effect: %s\n", f.FixSideEffect)
		}
	}
	return b.String()
}

// safeEndpoint appends path to an http(s) base URL. It refuses credentials, a
// query or a fragment, which could redirect the request.
func safeEndpoint(base, path string) (string, error) {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%q is not a usable http(s) origin: no credentials, query, or fragment", base)
	}
	u.Path = strings.TrimRight(u.Path, "/") + path
	return u.String(), nil
}
