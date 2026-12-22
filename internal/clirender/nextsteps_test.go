package clirender

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

func fnd(id string, sev model.Severity, rem model.RemediationKind) model.Finding {
	return model.NewFinding(id, "Title for "+id, sev, model.SourceSSH, rem,
		model.WithDescription("why it matters"),
		model.WithHowToFix("do the thing"),
	)
}

func report(fs ...model.Finding) model.Report {
	return model.Report{Findings: fs, Score: model.ScoreBreakdown{Overall: 42}}
}

func TestReportEndsWithActionableCommands(t *testing.T) {
	out := Text(report(fnd("ssh.rootlogin", model.SeverityHigh, model.RemediationReview)), Options{})

	for _, want := range []string{"Next:", "hostveil explain <id>", "hostveil fix <id>"} {
		if !strings.Contains(out, want) {
			t.Errorf("report does not offer %q:\n%s", want, out)
		}
	}
}

func TestFixAllOfferedOnlyWithAutoFindings(t *testing.T) {
	withAuto := Text(report(
		fnd("ssh.maxauthtries", model.SeverityLow, model.RemediationAuto),
		fnd("ssh.x11forwarding", model.SeverityLow, model.RemediationAuto),
		fnd("firewall.inactive", model.SeverityHigh, model.RemediationManual),
	), Options{})
	if !strings.Contains(withAuto, "hostveil fix --all") {
		t.Error("fix --all not offered when Auto findings exist")
	}
	if !strings.Contains(withAuto, "safe (Auto) fixes (2)") {
		t.Errorf("count should be the Auto findings only, got:\n%s", withAuto)
	}

	noAuto := Text(report(
		fnd("firewall.inactive", model.SeverityHigh, model.RemediationManual),
		fnd("ssh.rootlogin", model.SeverityHigh, model.RemediationReview),
	), Options{})
	if strings.Contains(noAuto, "fix --all") {
		t.Errorf("fix --all offered with nothing to apply:\n%s", noAuto)
	}
}

func TestNoNextStepsOnACleanReport(t *testing.T) {
	if out := Text(report(), Options{}); strings.Contains(out, "Next:") {
		t.Errorf("clean report should not suggest next steps:\n%s", out)
	}
}

func TestVerboseHintOnlyWhenNotAlreadyVerbose(t *testing.T) {
	f := fnd("ssh.rootlogin", model.SeverityHigh, model.RemediationReview)
	if !strings.Contains(Text(report(f), Options{}), "hostveil scan -v") {
		t.Error("plain output should mention -v")
	}
	if strings.Contains(Text(report(f), Options{Verbose: true}), "hostveil scan -v") {
		t.Error("-v should not be suggested to someone already using it")
	}
}

// An unclosed sequence leaves the user's terminal in the last color used.
func TestColoredOutputResetsEveryEscape(t *testing.T) {
	out := Text(report(
		fnd("ssh.rootlogin", model.SeverityHigh, model.RemediationReview),
		fnd("ssh.maxauthtries", model.SeverityLow, model.RemediationAuto),
	), Options{Color: true, Verbose: true})

	if !strings.Contains(out, "\x1b[") {
		t.Fatal("Color:true produced no escape sequences at all")
	}
	// \x1b[0m clears every attribute, so several sets with one reset are fine.
	// The report only has to end reset.
	const reset = "\x1b[0m"
	last := strings.LastIndex(out, "\x1b[")
	if last < 0 || !strings.HasPrefix(out[last:], reset) {
		t.Errorf("output ends with an unreset color escape (%q); the terminal would stay colored", out[last:min(last+20, len(out))])
	}
}

func TestUncoloredOutputHasNoEscapes(t *testing.T) {
	out := Text(report(fnd("ssh.rootlogin", model.SeverityHigh, model.RemediationReview)), Options{Verbose: true})
	if strings.Contains(out, "\x1b[") {
		t.Errorf("uncolored output leaked an ANSI escape:\n%q", out)
	}
}

func TestJSONIsValidAndCarriesTheReport(t *testing.T) {
	out, err := JSON(report(fnd("ssh.rootlogin", model.SeverityHigh, model.RemediationReview)))
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, out)
	}
	if _, ok := parsed["findings"]; !ok {
		t.Errorf("no findings key in JSON output: %v", keys(parsed))
	}
	if _, ok := parsed["score"]; !ok {
		t.Errorf("no score key in JSON output: %v", keys(parsed))
	}
	if strings.Contains(out, "\x1b[") {
		t.Error("JSON output must never contain ANSI escapes")
	}
	if strings.Contains(out, "Next:") {
		t.Error("JSON output must not carry the human-facing next-steps block")
	}
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
