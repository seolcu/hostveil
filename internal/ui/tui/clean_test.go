package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/seolcu/hostveil/internal/model"
)

func emptyList(t *testing.T, r model.Report) string {
	t.Helper()
	m := tea.Model(&appModel{mode: modeList})
	m = send(m, tea.WindowSizeMsg{Width: 100, Height: 40})
	m = send(m, scannedMsg{report: r})
	return m.(*appModel).View().Content
}

// "Clean" is a claim about the whole host, so an empty list may only say it when
// every domain completed. A host whose Docker socket was unreachable is not clean.
func TestListDoesNotClaimCleanWhenDomainsDidNotRun(t *testing.T) {
	for name, state := range map[string]model.ScanState{
		"skipped": model.ScanSkipped,
		"errored": model.ScanError,
		// Degraded ran and is scored, so it is the easiest to mistake for done.
		"degraded": model.ScanDegraded,
	} {
		t.Run(name, func(t *testing.T) {
			view := emptyList(t, model.Report{
				Domains: []model.DomainResult{
					{Source: model.SourceCompose, State: model.ScanDone},
					{Source: model.SourceCVE, State: state, Reason: "trivy is not installed"},
				},
			})
			if strings.Contains(view, "Clean.") {
				t.Errorf("claimed a clean host with a %s domain:\n%s", name, view)
			}
			if !strings.Contains(view, "did not complete") {
				t.Errorf("incomplete scan not called out:\n%s", view)
			}
		})
	}
}

func TestListClaimsCleanWhenEveryDomainRan(t *testing.T) {
	view := emptyList(t, model.Report{
		Domains: []model.DomainResult{
			{Source: model.SourceCompose, State: model.ScanDone},
			{Source: model.SourceCVE, State: model.ScanDone},
		},
	})
	if !strings.Contains(view, "No problems found. Clean.") {
		t.Errorf("a complete scan with no findings should read as clean:\n%s", view)
	}
}

// A report with no domains at all is a bare finding set and not a failed scan, so
// it gets no warning.
func TestListWithNoDomainsStillReadsClean(t *testing.T) {
	view := emptyList(t, model.Report{})
	if !strings.Contains(view, "No problems found. Clean.") {
		t.Errorf("a report with no domains should still read as clean:\n%s", view)
	}
}

// An empty list behind a narrow filter says nothing about the host.
func TestFilteredEmptyListStillNamesTheFilter(t *testing.T) {
	m := tea.Model(&appModel{mode: modeList})
	m = send(m, tea.WindowSizeMsg{Width: 100, Height: 40})
	m = send(m, scannedMsg{report: model.Report{
		Findings: []model.Finding{model.NewFinding(
			"ssh.rootlogin", "root login permitted", model.SeverityLow,
			model.SourceSSH, model.RemediationAuto)},
		Domains: []model.DomainResult{{Source: model.SourceCVE, State: model.ScanError}},
	}})
	// Narrow to a domain with no findings in it.
	am := m.(*appModel)
	am.filter.Source = model.SourceCompose
	am.rebuildActive()

	view := am.View().Content
	if !strings.Contains(view, "No findings match the filter.") {
		t.Errorf("filtered empty list should name the filter:\n%s", view)
	}
	if strings.Contains(view, "did not complete") {
		t.Errorf("filter message must not be replaced by the scan-coverage warning:\n%s", view)
	}
}

// The incomplete-scan message is longer than a narrow terminal. Clipped, it would
// read "No problems found in the domains that", which sounds like a clean result.
func TestEmptyListMessagesSurviveNarrowTerminals(t *testing.T) {
	reports := map[string]model.Report{
		"clean":      {Domains: []model.DomainResult{{Source: model.SourceCVE, State: model.ScanDone}}},
		"incomplete": {Domains: []model.DomainResult{{Source: model.SourceCVE, State: model.ScanError}}},
	}
	for _, w := range []int{40, 60, 80, 120} {
		for name, r := range reports {
			m := tea.Model(&appModel{mode: modeList})
			m = send(m, tea.WindowSizeMsg{Width: w, Height: 24})
			m = send(m, scannedMsg{report: r})
			view := m.(*appModel).View().Content

			for i, line := range strings.Split(view, "\n") {
				if got := visibleWidth(line); got > w {
					t.Errorf("width %d, %s: line %d is %d columns:\n%q", w, name, i, got, line)
				}
			}
			// Clipping loses the tail, so assert the last word.
			want := "complete."
			if name == "clean" {
				want = "Clean."
			}
			if !strings.Contains(view, want) {
				t.Errorf("width %d, %s: message clipped before %q:\n%s", w, name, want, view)
			}
		}
	}
}
