package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/fix/fixtest"
	"github.com/seolcu/hostveil/internal/model"
)

// checksSlug is the docs page the generated fix-actions section goes into, and
// fixActionsMarker is where it goes.
const (
	checksSlug       = "checks"
	fixActionsMarker = "<!--fix-actions-->"
)

// shortDomainLabelsKo is the Korean counterpart to model.Source.Label(), which is
// English only. The labels sit in a heading, so keep them short.
var shortDomainLabelsKo = map[model.Source]string{
	model.SourceCompose:   "컨테이너",
	model.SourceSSH:       "SSH",
	model.SourceFirewall:  "방화벽",
	model.SourceUpdates:   "업데이트",
	model.SourceCVE:       "CVE",
	model.SourcePorts:     "포트",
	model.SourceAccounts:  "계정",
	model.SourceFilePerms: "파일 권한",
	model.SourceAgent:     "AI 에이전트",
	model.SourceSysctl:    "커널",
	model.SourceDockerd:   "Dockerd",
	model.SourceSystemd:   "서비스",
	model.SourceProxy:     "프록시",
	model.SourceKube:      "쿠버네티스",
	model.SourceProxmox:   "Proxmox",
	model.SourceForensic:  "포렌식",
	model.SourceBackup:    "백업",
}

// domainHeading is a domain's <h3> in the page's own language.
func domainHeading(lang string, src model.Source) (string, error) {
	if lang == "en" {
		return src.Label(), nil
	}
	label, ok := shortDomainLabelsKo[src]
	if !ok {
		return "", fmt.Errorf("fix-actions: %s has no Korean domain heading in shortDomainLabelsKo", src)
	}
	return label, nil
}

// renderFixActions builds the "what each fix does" section of the checks page:
// every registered fix, with what applying it changes, read from the registry.
//
// Headings are localized. A fix's Label, Benefit and Warning exist only in
// English, so their paragraphs carry lang="en" for screen readers and browser
// translation.
func renderFixActions(lang string) (string, error) {
	registry := fix.Default()

	byDomain := map[model.Source][]string{}
	for _, id := range registry.Patterns() {
		src, ok := domainOf(id)
		if !ok {
			return "", fmt.Errorf("fix-actions: %q does not start with a known domain prefix", id)
		}
		byDomain[src] = append(byDomain[src], id)
	}
	for src := range byDomain {
		sort.Strings(byDomain[src])
	}

	var b strings.Builder
	for _, src := range model.AllSources() {
		ids := byDomain[src]
		if len(ids) == 0 {
			continue
		}
		heading, err := domainHeading(lang, src)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "          <h3>%s</h3>\n", escText(heading))
		b.WriteString("          <dl class=\"fix-actions\">\n")
		for _, id := range ids {
			entry, err := renderOneFix(registry, id)
			if err != nil {
				return "", err
			}
			b.WriteString(entry)
		}
		b.WriteString("          </dl>\n")
	}
	return strings.TrimRight(b.String(), "\n"), nil
}

// domainOf reads the domain prefix off a finding ID ("ssh.rootlogin" is
// SourceSSH).
func domainOf(id string) (model.Source, bool) {
	prefix, _, ok := strings.Cut(id, ".")
	if !ok {
		return 0, false
	}
	for _, src := range model.AllSources() {
		if src.String() == prefix {
			return src, true
		}
	}
	return 0, false
}

// renderOneFix renders one finding's entry. id comes from registry.Patterns(), so
// a fix that does not build is an error.
func renderOneFix(registry *fix.Registry, id string) (string, error) {
	fx, ok, err := registry.Build(fixtest.Finding(id))
	if err != nil {
		return "", fmt.Errorf("fix-actions: building %s: %w", id, err)
	}
	if !ok {
		return "", fmt.Errorf("fix-actions: %s is in Patterns() but Build reports no fix", id)
	}

	effective := fx.EffectiveKind()
	kind := kindLabels[effective]
	if kind == "" {
		return "", fmt.Errorf("fix-actions: %s resolved to a kind with no label", id)
	}
	if len(fx.Actions) == 0 {
		return "", fmt.Errorf("fix-actions: %s built a fix with no actions", id)
	}
	kindClass := "fix-kind"
	if effective == model.RemediationReview {
		kindClass += " review"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "            <dt id=\"fix-%s\"><code>%s</code> <span class=\"%s\">%s</span></dt>\n",
		escAttr(id), escText(id), kindClass, escText(kind))
	b.WriteString("            <dd>\n")
	if len(fx.Actions) == 1 {
		action, err := renderAction(fx.Actions[0], "")
		if err != nil {
			return "", fmt.Errorf("fix-actions: %s: %w", id, err)
		}
		b.WriteString(action)
	} else {
		// Alternatives of a Review fix. Actions[0] is the one `fix --all
		// --review` applies.
		b.WriteString("              <ul>\n")
		for i, a := range fx.Actions {
			suffix := ""
			if i == 0 {
				suffix = " (recommended)"
			}
			action, err := renderAction(a, suffix)
			if err != nil {
				return "", fmt.Errorf("fix-actions: %s: %w", id, err)
			}
			b.WriteString("                <li>\n")
			b.WriteString(action)
			b.WriteString("                </li>\n")
		}
		b.WriteString("              </ul>\n")
	}
	b.WriteString("            </dd>\n")
	return b.String(), nil
}

// renderAction renders one action's label, benefit and warning. Text goes through
// inline() because register.go writes paths and commands in backticks. An exec
// action has no rollback, so one without a Warning fails the build, as does any
// action without a Benefit: this path never goes through fix.Validate.
func renderAction(a fix.Action, labelSuffix string) (string, error) {
	if a.Benefit == "" {
		return "", fmt.Errorf("action (%q) carries no Benefit", a.Label)
	}
	if a.Kind == fix.ActionExec && a.Warning == "" {
		return "", fmt.Errorf("an exec action (%q) carries no Warning", a.Label)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "              <p lang=\"en\">%s%s</p>\n", inline(a.Label), labelSuffix)
	fmt.Fprintf(&b, "              <p class=\"fix-benefit\" lang=\"en\"><span aria-hidden=\"true\">✓</span> %s</p>\n", inline(a.Benefit))
	if a.Warning != "" {
		fmt.Fprintf(&b, "              <p class=\"fix-warning\" lang=\"en\"><span aria-hidden=\"true\">⚠</span> %s</p>\n", inline(a.Warning))
	}
	return b.String(), nil
}

// fixKindCell matches one row of the checks table, capturing the ID and an Auto
// or Review Fix cell.
var fixKindCell = regexp.MustCompile(
	`(<tr><td><code>([a-z0-9.\-]+)</code></td>.*?<td>)(` +
		regexp.QuoteMeta(kindLabels[model.RemediationAuto]) + `|` +
		regexp.QuoteMeta(kindLabels[model.RemediationReview]) + `)(</td></tr>)`)

// linkFixColumnRows links each Auto or Review cell of the rendered checks table
// to its entry in the fix-actions section. A row with no registered fix stays
// plain text, because its link would lead nowhere.
func linkFixColumnRows(html string, registry *fix.Registry) string {
	return fixKindCell.ReplaceAllStringFunc(html, func(m string) string {
		sub := fixKindCell.FindStringSubmatch(m)
		before, id, kind, after := sub[1], sub[2], sub[3], sub[4]
		if !registry.Has(id) {
			return m
		}
		return before + `<a href="#fix-` + id + `">` + kind + `</a>` + after
	})
}
