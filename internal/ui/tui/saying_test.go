package tui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/glyph"
	"github.com/seolcu/hostveil/internal/model"
)

// The three summaries draw their tick from the glyph table, so the plain and Nerd
// renderings differ.
func TestEverySummaryDrawsItsTickFromTheGlyphTable(t *testing.T) {
	outcome := model.FixOutcome{Success: true, CheckpointID: "cp1", RestartHint: "redis"}
	rollback := model.RollbackOutcome{RestoredFiles: []string{"/etc/ssh/sshd_config"}}
	batch := model.BatchOutcome{Message: "Applied 3 fixes."}

	for name, summarise := range map[string]func(*appModel) string{
		"applySummary":    func(m *appModel) string { return m.applySummary(outcome) },
		"rollbackSummary": func(m *appModel) string { return m.rollbackSummary(rollback) },
		"batchSummary":    func(m *appModel) string { return m.batchSummary(batch) },
	} {
		plainSet := summarise(&appModel{gl: glyph.Plain})
		nerdSet := summarise(&appModel{gl: glyph.Nerd})
		if plainSet == nerdSet {
			t.Errorf("%s renders identically in both glyph sets, so it is not asking the table", name)
		}
		if !strings.HasPrefix(plainSet, glyph.Plain.Of(glyph.OK)) {
			t.Errorf("%s does not lead with the table's tick: %q", name, plainSet)
		}
		if !strings.HasPrefix(nerdSet, glyph.Nerd.Of(glyph.OK)) {
			t.Errorf("%s does not lead with the table's Nerd tick: %q", name, nerdSet)
		}
	}
}

func TestASummaryWithNoScoreSaysNA(t *testing.T) {
	m := &appModel{gl: glyph.Plain}
	for _, got := range []string{m.applySummary(model.FixOutcome{Success: true}), m.rollbackSummary(model.RollbackOutcome{})} {
		if !strings.Contains(got, "New score: N/A") || strings.Contains(got, "/100") {
			t.Errorf("summary = %q", got)
		}
	}
}

// A summary is several facts on separate lines, and the message screen keeps them
// apart. textwidth.Wrap treats a newline as a space, so wrapping the whole status
// at once would join them.
func TestTheMessageScreenKeepsTheFactsApart(t *testing.T) {
	m := &appModel{mode: modeMessage, width: 96, height: 34, selected: map[string]bool{}}
	m.status = m.applySummary(model.FixOutcome{
		Success: true, CheckpointID: "cp1", RestartHint: "redis",
		NewScore: model.ScoreBreakdown{Overall: 61, Applicable: true},
	})

	// From the message's own first line, which skips the header.
	var found []string
	for _, line := range strings.Split(plain(m.View().Content), "\n") {
		s := strings.TrimSpace(line)
		if len(found) == 0 && !strings.Contains(s, "Fix applied.") {
			continue
		}
		if s == "" && len(found) > 0 {
			continue
		}
		if strings.Contains(s, "press any key") {
			break
		}
		found = append(found, s)
	}
	if len(found) < 4 {
		t.Fatalf("the message rendered as %d lines, so the facts were reflowed into a paragraph:\n%v", len(found), found)
	}
	for i, want := range []string{"Fix applied.", "New score: 61/100", "Press h to undo it.", "restart 'redis'"} {
		if !strings.Contains(found[i], want) {
			t.Errorf("line %d is %q, want it to carry %q", i, found[i], want)
		}
	}
}

// The screen an operator reads before pressing y names the finding, its kind, the
// file it edits and whether it can be undone.
func TestThePreviewSaysWhatItIsBeforeItAsks(t *testing.T) {
	m := &appModel{mode: modePreview, width: 96, height: 34, selected: map[string]bool{}}
	m.preview = model.FixPreview{
		FindingID: "compose.ds018", Label: "Bind redis to loopback", Kind: model.RemediationAuto,
		Actions: []model.ActionPreview{{Index: 0, Label: "Publish on 127.0.0.1 only", Type: "edit",
			Path: "/opt/stacks/cloud/docker-compose.yml",
			Diff: "--- a\n+++ b\n@@ -1 +1 @@\n-      - \"6379:6379\"\n+      - \"127.0.0.1:6379:6379\"\n"}},
	}
	got := plain(m.View().Content)

	for _, want := range []string{
		"COMPOSE.DS018",                        // which finding this repairs
		"AUTO",                                 // and how much judgement Hostveil thinks it needs
		"/opt/stacks/cloud/docker-compose.yml", // the file it edits
		"Backed up first",                      // and that it can be undone
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the preview does not say %q before asking to apply:\n%s", want, got)
		}
	}
}

// A command is not file-backed, so its preview must not claim a backup.
func TestThePreviewPromisesNoBackupForACommand(t *testing.T) {
	m := &appModel{mode: modePreview, width: 96, height: 34, selected: map[string]bool{}}
	m.preview = model.FixPreview{
		FindingID: "cve.outdated-image", Label: "Update the image", Kind: model.RemediationReview,
		Actions: []model.ActionPreview{{Index: 0, Label: "Pull and recreate", Type: "exec",
			Warning:  "Hostveil cannot roll this back.",
			Commands: [][]string{{"docker", "compose", "pull", "nextcloud"}}}},
	}
	got := plain(m.View().Content)
	if strings.Contains(got, "Backed up first") {
		t.Errorf("the preview promises a backup for a command that writes no file:\n%s", got)
	}
	if !strings.Contains(got, "cannot roll this back") {
		t.Errorf("the preview does not say the command cannot be undone:\n%s", got)
	}
}

// An irreversible edit writes a file and still cannot be undone.
func TestThePreviewPromisesNoUndoForAnIrreversibleEdit(t *testing.T) {
	m := &appModel{mode: modePreview, width: 96, height: 34, selected: map[string]bool{}}
	m.preview = model.FixPreview{
		FindingID: "kube.secrets-unencrypted", Label: "Encrypt Kubernetes Secrets at rest", Kind: model.RemediationReview,
		Actions: []model.ActionPreview{{Index: 0, Label: "Write the drop-in and rotate the keys", Type: "edit",
			Path: "/etc/rancher/k3s/config.yaml.d/99-hostveil-secrets-encryption.yaml", Irreversible: true,
			Diff: "--- a\n+++ b\n@@ -0,0 +1 @@\n+secrets-encryption: true\n"}},
	}
	got := plain(m.View().Content)
	if strings.Contains(got, "Backed up first") {
		t.Errorf("the preview promises an undo for an edit that has none:\n%s", got)
	}
	if !strings.Contains(got, "cannot roll this back") {
		t.Errorf("the preview does not say the edit cannot be undone:\n%s", got)
	}
}

func TestBatchSummaryNamesWhatFailed(t *testing.T) {
	m := &appModel{}
	o := model.BatchOutcome{Message: "Applied 0 · failed 1.",
		Failed: map[string]string{"ssh.rootlogin": "sshd -t refused the file"}}
	got := m.batchSummary(o)
	if strings.Contains(got, m.gl.Of(glyph.OK)) {
		t.Errorf("a batch with a failure is marked as a success:\n%s", got)
	}
	if !strings.Contains(got, "ssh.rootlogin: sshd -t refused the file") {
		t.Errorf("the failure and its reason are missing:\n%s", got)
	}

	for i := range 10 {
		o.Failed[fmt.Sprintf("compose.ds018 (svc-%d)", i)] = "no"
	}
	if got = m.batchSummary(o); !strings.Contains(got, "and 6 more") {
		t.Errorf("a long list of failures is not cut:\n%s", got)
	}
}
