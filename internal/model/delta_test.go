package model

import "testing"

func report(findings ...Finding) Report { return Report{Findings: findings} }

func TestComputeDelta(t *testing.T) {
	a := NewFinding("compose.ds001", "a", SeverityHigh, SourceCompose, RemediationManual, WithService("app"))
	b := NewFinding("ssh.rootlogin", "b", SeverityHigh, SourceSSH, RemediationReview)
	c := NewFinding("firewall.inactive", "c", SeverityHigh, SourceFirewall, RemediationManual)

	prev := report(a, b) // had a, b
	curr := report(b, c) // b remains, c is new, a resolved

	d := ComputeDelta(prev, curr)
	if len(d.Resolved) != 1 || d.Resolved[0].ID != "compose.ds001" {
		t.Errorf("resolved = %+v", d.Resolved)
	}
	if len(d.New) != 1 || d.New[0].ID != "firewall.inactive" {
		t.Errorf("new = %+v", d.New)
	}
	if d.StillPresent != 1 {
		t.Errorf("still present = %d, want 1", d.StillPresent)
	}
	if !d.HasChanges() {
		t.Error("expected HasChanges")
	}
}

func TestComputeDeltaFixedFindingsResolved(t *testing.T) {
	a := NewFinding("compose.ds001", "a", SeverityHigh, SourceCompose, RemediationAuto, WithService("app"))
	prev := report(a)
	fixed := a
	fixed.Fixed = true
	curr := report(fixed) // same finding, now marked fixed → resolved

	d := ComputeDelta(prev, curr)
	if len(d.Resolved) != 1 {
		t.Errorf("a fixed finding should count as resolved, got %+v", d)
	}
}

// An aggregate finding keeps one Key() while the CVEs behind it change.
func TestComputeDeltaDetectsMovementUnderAStableKey(t *testing.T) {
	before := NewFinding("cve.outdated-image", "outdated", SeverityHigh,
		SourceCVE, RemediationReview, WithService("cloud/nextcloud"),
		WithEvidence("count", "3627"), WithEvidence("cves", "CVE-1, CVE-2"))
	after := NewFinding("cve.outdated-image", "outdated", SeverityHigh,
		SourceCVE, RemediationReview, WithService("cloud/nextcloud"),
		WithEvidence("count", "3630"), WithEvidence("cves", "CVE-1, CVE-2, CVE-3"))

	d := ComputeDelta(report(before), report(after))

	if len(d.Changed) != 1 {
		t.Fatalf("expected 1 changed finding, got %+v", d.Changed)
	}
	if d.StillPresent != 0 {
		t.Errorf("still present = %d, want 0; changed and unchanged must not overlap", d.StillPresent)
	}
	if len(d.Resolved) != 0 || len(d.New) != 0 {
		t.Errorf("a moved finding is neither resolved nor new: %+v", d)
	}
	if got := d.Changed[0].ChangedEvidence(); len(got) != 2 || got[0] != "count" || got[1] != "cves" {
		t.Errorf("changed evidence = %v, want [count cves] sorted", got)
	}
	if !d.HasChanges() {
		t.Error("a moved finding is a change")
	}
}

func TestComputeDeltaDetectsSeverityMovement(t *testing.T) {
	before := NewFinding("cve.outdated-image", "t", SeverityMedium, SourceCVE,
		RemediationReview, WithService("media/redis"))
	after := NewFinding("cve.outdated-image", "t", SeverityHigh, SourceCVE,
		RemediationReview, WithService("media/redis"))

	d := ComputeDelta(report(before), report(after))
	if len(d.Changed) != 1 {
		t.Fatalf("a severity change is a change, got %+v", d)
	}
	if len(d.Changed[0].ChangedEvidence()) != 0 {
		t.Error("no evidence moved; only severity did")
	}
}

// A release rewords descriptions; the host has not changed.
func TestComputeDeltaIgnoresProse(t *testing.T) {
	before := NewFinding("ssh.rootlogin", "t", SeverityHigh, SourceSSH,
		RemediationReview, WithDescription("old wording"), WithHowToFix("old fix text"))
	after := NewFinding("ssh.rootlogin", "t", SeverityHigh, SourceSSH,
		RemediationReview, WithDescription("new wording"), WithHowToFix("new fix text"))

	d := ComputeDelta(report(before), report(after))
	if len(d.Changed) != 0 {
		t.Errorf("reworded prose is not a change on the host: %+v", d.Changed)
	}
	if d.StillPresent != 1 {
		t.Errorf("still present = %d, want 1", d.StillPresent)
	}
}

func TestEvidenceListDeltaNamesMembers(t *testing.T) {
	before := NewFinding("cve.outdated-image", "t", SeverityHigh, SourceCVE,
		RemediationReview, WithService("cloud/nextcloud"),
		WithEvidence("cves", "CVE-1, CVE-2, CVE-3"))
	after := NewFinding("cve.outdated-image", "t", SeverityHigh, SourceCVE,
		RemediationReview, WithService("cloud/nextcloud"),
		WithEvidence("cves", "CVE-2, CVE-3, CVE-4, CVE-5"))

	d := ComputeDelta(report(before), report(after))
	if len(d.Changed) != 1 {
		t.Fatalf("expected 1 changed, got %+v", d)
	}
	added, removed := d.Changed[0].EvidenceListDelta("cves")
	if len(added) != 2 || added[0] != "CVE-4" || added[1] != "CVE-5" {
		t.Errorf("added = %v, want [CVE-4 CVE-5] sorted", added)
	}
	if len(removed) != 1 || removed[0] != "CVE-1" {
		t.Errorf("removed = %v, want [CVE-1]", removed)
	}
}

func TestEvidenceListDeltaIgnoresReordering(t *testing.T) {
	c := FindingChange{
		Previous: NewFinding("x", "t", SeverityHigh, SourceCVE, RemediationManual,
			WithEvidence("cves", "CVE-1, CVE-2")),
		Current: NewFinding("x", "t", SeverityHigh, SourceCVE, RemediationManual,
			WithEvidence("cves", "CVE-2, CVE-1")),
	}
	added, removed := c.EvidenceListDelta("cves")
	if len(added) != 0 || len(removed) != 0 {
		t.Errorf("reorder reported as membership change: +%v -%v", added, removed)
	}
}

func TestEvidenceListDeltaIsNotCVESpecific(t *testing.T) {
	c := FindingChange{
		Previous: NewFinding("accounts.emptypassword", "t", SeverityHigh,
			SourceAccounts, RemediationManual, WithEvidence("accounts", "guest")),
		Current: NewFinding("accounts.emptypassword", "t", SeverityHigh,
			SourceAccounts, RemediationManual, WithEvidence("accounts", "guest, backup")),
	}
	added, _ := c.EvidenceListDelta("accounts")
	if len(added) != 1 || added[0] != "backup" {
		t.Errorf("added = %v, want [backup]", added)
	}
}

func TestComputeDeltaExcludesDomainsThatDidNotRun(t *testing.T) {
	f := NewFinding("ssh.rootlogin", "root", SeverityHigh, SourceSSH, RemediationReview)
	prev := Report{
		Findings: []Finding{f},
		Domains:  []DomainResult{{Source: SourceSSH, State: ScanDone}},
	}
	curr := Report{
		Findings: nil,
		Domains:  []DomainResult{{Source: SourceSSH, State: ScanError}},
	}
	d := ComputeDelta(prev, curr)
	if len(d.Resolved) != 0 {
		t.Errorf("errored domain falsely reported %d resolved findings", len(d.Resolved))
	}
}

func TestPointsLeftPendingResolvesConsequences(t *testing.T) {
	root := NewFinding("compose.ds018", "exposed", SeverityHigh, SourceCompose, RemediationAuto, WithService("db"))
	root.Fixed = true
	root.Pending = true
	consequence := NewFinding("ports.exposed-service", "port", SeverityHigh, SourcePorts, RemediationManual, WithService("db"))
	consequence.ResolvedBy = []string{root.Key()}

	states := map[Source]ScanState{
		SourceCompose: ScanDone,
		SourcePorts:   ScanDone,
	}
	score := ScoreReport([]Finding{root, consequence}, states)
	if score.Left.Pending == 0 {
		t.Fatalf("Left.Pending = 0, want > 0")
	}
	if int(score.Overall)+int(score.Left.Pending) != 100 {
		t.Errorf("Overall (%d) + Left.Pending (%d) = %d, want 100",
			score.Overall, score.Left.Pending, int(score.Overall)+int(score.Left.Pending))
	}
}

func TestComputeDeltaDoesNotCallAnUnseenFindingResolved(t *testing.T) {
	a := NewFinding("compose.ds001", "a", SeverityHigh, SourceCompose, RemediationManual, WithService("app"))
	at := func(state ScanState, reason string, fs ...Finding) Report {
		return Report{Findings: fs, Domains: []DomainResult{{Source: SourceCompose, State: state, Reason: reason}}}
	}
	for _, tc := range []struct {
		name       string
		prev, curr Report
		resolved   int
	}{
		{"coverage lost", at(ScanDone, "", a), at(ScanDegraded, "cannot read app"), 0},
		{"a different gap", at(ScanDegraded, "cannot read db", a), at(ScanDegraded, "cannot read app"), 0},
		{"the same gap", at(ScanDegraded, "cannot read db", a), at(ScanDegraded, "cannot read db"), 1},
		{"coverage regained", at(ScanDegraded, "cannot read db", a), at(ScanDone, ""), 1},
	} {
		if got := len(ComputeDelta(tc.prev, tc.curr).Resolved); got != tc.resolved {
			t.Errorf("%s: %d resolved, want %d", tc.name, got, tc.resolved)
		}
	}
}
