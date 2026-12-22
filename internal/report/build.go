package report

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/seolcu/hostveil/internal/model"
)

// buildDoc turns a completed scan into the structure the Markdown renderer
// walks. The renderer itself never reads package model.
func buildDoc(r model.Report, version string) Doc {
	hostname, _ := os.Hostname()
	d := Doc{
		Title:     "Hostveil security report",
		Generated: time.Now().UTC(),
		Version:   version,
		Hostname:  hostname,
	}

	d.Sections = append(d.Sections, scoreSection(r.Score))
	d.Sections = append(d.Sections, domainsScoreSection(r.Score))
	d.Sections = append(d.Sections, domainsScannedSection(r.Domains))
	d.Sections = append(d.Sections, severityLegendSection())
	d.Sections = append(d.Sections, findingsSections(r.Select(model.Filter{}), r.Score.Applicable)...)

	return d
}

func scoreSection(score model.ScoreBreakdown) Section {
	sec := Section{Heading: "Overall score", Level: 1}
	if !score.Applicable {
		sec.Paragraphs = []string{
			"There is no score, because every domain was skipped or failed.",
		}
		return sec
	}

	sec.KV = append(sec.KV, KV{"Score", fmt.Sprintf("%d/100", score.Overall)})
	if after, ok := score.Headroom(); ok {
		sec.KV = append(sec.KV, KV{"After safe fixes", fmt.Sprintf("%d/100", after)})
	}
	sec.Paragraphs = []string{
		"Each domain starts at 100 and loses points for its findings. The overall score " +
			"combines the domains that ran. Domains that matter more to the host count for " +
			"more, and one very low domain lowers it more than a plain average would. A " +
			"domain that could not be scanned is left out of the score, so check \"Domains " +
			"scanned\" below for what this report does not cover.",
	}
	if _, ok := score.Headroom(); ok {
		sec.Paragraphs = append(sec.Paragraphs,
			"\"After safe fixes\" is the score once every Auto fix has been applied "+
				"and has taken effect. It is left out where the score would not change.")
	}
	return sec
}

func domainsScoreSection(score model.ScoreBreakdown) Section {
	t := &Table{Headers: []string{"Domain", "Score", "Coverage", "After safe fixes"}}
	for _, ax := range score.Axes {
		coverage := "full"
		switch {
		case !ax.Applicable:
			coverage = "not run"
		case ax.Degraded:
			coverage = "partial"
		}
		after := ""
		if val, ok := ax.Headroom(); ok {
			after = fmt.Sprintf("%d", val)
		}
		t.Rows = append(t.Rows, []string{ax.Label, ax.ValueText(), coverage, after})
	}
	return Section{Heading: "Score by domain", Level: 1, Table: t}
}

func domainsScannedSection(domains []model.DomainResult) Section {
	t := &Table{Headers: []string{"Domain", "Result", "Detail"}}
	for _, dom := range domains {
		detail := dom.Reason
		if detail == "" {
			detail = "-"
		}
		t.Rows = append(t.Rows, []string{dom.Source.Label(), dom.State.String(), detail})
	}
	return Section{
		Heading: "Domains scanned",
		Level:   1,
		Paragraphs: []string{
			"What happened when Hostveil scanned each domain. A domain that was skipped or " +
				"failed was not checked, so it may have problems this report does not list. A " +
				"degraded domain was checked only in part.",
		},
		Table: t,
	}
}

func severityLegendSection() Section {
	sec := Section{
		Heading: "Severity levels",
		Level:   1,
		Paragraphs: []string{
			"The level says how urgent a finding is.",
		},
	}
	for _, sev := range model.AllSeverities() {
		sec.KV = append(sec.KV, KV{Key: sev.String(), Value: sev.Description()})
	}
	return sec
}

// findingsSections groups active findings by severity, in model.SortFindings
// order. scanned is false when no domain ran.
func findingsSections(active []model.Finding, scanned bool) []Section {
	model.SortFindings(active)

	header := Section{
		Heading: fmt.Sprintf("Findings (%d active)", len(active)),
		Level:   1,
	}
	if len(active) == 0 && !scanned {
		header.Paragraphs = []string{"No domain could be scanned, so this report does not show whether the host is safe."}
		return []Section{header}
	}
	if len(active) == 0 {
		header.Paragraphs = []string{"No active findings in the domains that were scanned."}
		return []Section{header}
	}

	sections := []Section{header}
	var current model.Severity
	var group []FindingBlock
	flush := func() {
		if len(group) == 0 {
			return
		}
		sections = append(sections, Section{
			Heading:  fmt.Sprintf("%s (%d)", capitalize(current.String()), len(group)),
			Level:    2,
			Findings: group,
		})
	}
	for i, f := range active {
		if i == 0 || f.Severity != current {
			flush()
			current = f.Severity
			group = nil
		}
		group = append(group, findingBlock(f))
	}
	flush()
	return sections
}

func findingBlock(f model.Finding) FindingBlock {
	fb := FindingBlock{
		Title:            f.Title,
		Domain:           f.Source.Label(),
		Service:          f.Service,
		Description:      f.Description,
		HowToFix:         f.HowToFix,
		WhyNoFix:         f.WhyNoFix,
		FixBenefit:       f.FixBenefit,
		FixSideEffect:    f.FixSideEffect,
		RemediationLabel: remediationContext(f.Remediation),
	}
	for k, v := range f.Evidence {
		fb.Evidence = append(fb.Evidence, KV{k, v})
	}
	sort.Slice(fb.Evidence, func(i, j int) bool { return fb.Evidence[i].Key < fb.Evidence[j].Key })
	return fb
}

// remediationContext adds one clause to the remediation label, for a reader who
// has never used Hostveil.
func remediationContext(k model.RemediationKind) string {
	switch k {
	case model.RemediationAuto:
		return k.Label() + ": a safe fix. Hostveil can apply it and roll it back."
	case model.RemediationReview:
		return k.Label() + ": Hostveil has a fix. Read its side effects before you apply it."
	case model.RemediationManual:
		return k.Label() + ": there is no automatic fix. Follow the steps below."
	case model.RemediationUnavailable:
		return k.Label() + ": no fix has been released yet."
	default:
		return k.Label()
	}
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
