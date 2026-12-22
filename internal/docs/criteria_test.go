package docs

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/clirender"
	"github.com/seolcu/hostveil/internal/model"
)

func criteriaPages(t *testing.T, slug string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, lang := range []string{"en", "ko"} {
		out[lang] = readRepoFile(t, fmt.Sprintf("cmd/sitegen/content/%s/docs/%s.html", lang, slug))
	}
	return out
}

// Code scanning ranks by security-severity, so the CLI page publishes the values
// a user will see there. The mapping is read out of a real export.
func TestTheCLIPagePublishesTheSARIFMapping(t *testing.T) {
	// The security-severity is on the rule, and rules are deduplicated by finding
	// ID, so each severity needs an ID of its own.
	ids := map[model.Severity]string{
		model.SeverityHigh: "ssh.rootlogin", model.SeverityMedium: "ssh.maxauthtries",
		model.SeverityLow: "ssh.x11forwarding",
	}
	var findings []model.Finding
	for _, sev := range model.AllSeverities() {
		findings = append(findings, model.NewFinding(
			ids[sev], "t", sev, model.SourceSSH, model.RemediationManual))
	}
	out, err := clirender.SARIF(model.Report{Findings: findings}, "test")
	if err != nil {
		t.Fatalf("rendering SARIF: %v", err)
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string            `json:"id"`
						Properties map[string]string `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("parsing the SARIF Hostveil just wrote: %v", err)
	}
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != len(findings) {
		t.Fatalf("the export carried %d runs and %d results, want 1 and %d",
			len(doc.Runs), len(doc.Runs[0].Results), len(findings))
	}
	sevOf := map[string]string{}
	for _, r := range doc.Runs[0].Tool.Driver.Rules {
		sevOf[r.ID] = r.Properties["security-severity"]
	}

	pages := criteriaPages(t, "cli")
	for _, res := range doc.Runs[0].Results {
		want := []string{"<code>" + res.Level + "</code>"}
		if sev := sevOf[res.RuleID]; sev != "" {
			// Matched as a table cell, because the prose beside it names GitHub's
			// own thresholds.
			want = append(want, "<td>"+sev+"</td>")
		} else {
			t.Errorf("%s carries no security-severity, which is what code scanning ranks by", res.RuleID)
		}
		for _, w := range want {
			for lang, body := range pages {
				if !strings.Contains(body, w) {
					t.Errorf("%s cli page does not publish %q, which the SARIF export emits", lang, w)
				}
			}
		}
	}
}
