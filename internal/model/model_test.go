package model

import "testing"

// A zero value that meant a real kind or domain would give an incomplete
// finding a fix button or a scoring axis.
func TestZeroValuesAreInert(t *testing.T) {
	var rem RemediationKind
	if rem != RemediationUnset {
		t.Fatalf("zero RemediationKind = %v, want RemediationUnset", rem)
	}
	if rem.IsFixable() {
		t.Error("unset remediation must not be fixable")
	}
	if rem.Valid() {
		t.Error("unset remediation must not be valid")
	}

	var src Source
	if src != SourceUnset {
		t.Fatalf("zero Source = %v, want SourceUnset", src)
	}
	if src.Valid() {
		t.Error("unset source must not be valid")
	}
}

// A claim of absence asks Complete. If the two agreed on a degraded domain, a
// checker that saw half its ground could report a finding gone.
func TestRanAndCompleteDifferOnlyOnDegraded(t *testing.T) {
	for _, s := range []ScanState{ScanPending, ScanRunning, ScanDone, ScanSkipped, ScanDegraded, ScanError} {
		if s == ScanDegraded {
			if !s.Ran() || s.Complete() {
				t.Errorf("%v: Ran=%v Complete=%v, want true/false; degraded is the whole distinction",
					s, s.Ran(), s.Complete())
			}
			continue
		}
		if s.Ran() != s.Complete() {
			t.Errorf("%v: Ran=%v but Complete=%v; only ScanDegraded may differ",
				s, s.Ran(), s.Complete())
		}
	}
	if !ScanDone.Complete() {
		t.Error("ScanDone must be complete")
	}
}

func TestIncompleteDomains(t *testing.T) {
	for name, tc := range map[string]struct {
		domains []DomainResult
		want    int
	}{
		// No scan behind the report, which is different from everything failing.
		"no domains at all": {nil, 0},
		"all done": {[]DomainResult{
			{Source: SourceCVE, State: ScanDone},
			{Source: SourceCompose, State: ScanDone},
		}, 0},
		"one skipped": {[]DomainResult{
			{Source: SourceCVE, State: ScanSkipped},
			{Source: SourceCompose, State: ScanDone},
		}, 1},
		"degraded counts": {[]DomainResult{
			{Source: SourceCompose, State: ScanDegraded},
		}, 1},
		"errored counts": {[]DomainResult{
			{Source: SourceCompose, State: ScanError},
		}, 1},
		"every kind": {[]DomainResult{
			{Source: SourceCompose, State: ScanDone},
			{Source: SourceSSH, State: ScanSkipped},
			{Source: SourceCVE, State: ScanDegraded},
			{Source: SourcePorts, State: ScanError},
		}, 3},
		"absent presence-gated domains excluded": {[]DomainResult{
			{Source: SourceSSH, State: ScanDone},
			{Source: SourceProxmox, State: ScanSkipped},
			{Source: SourceKube, State: ScanSkipped},
		}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			if got := (Report{Domains: tc.domains}).IncompleteDomains(); got != tc.want {
				t.Errorf("IncompleteDomains() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestRemediationFixability(t *testing.T) {
	fixable := map[RemediationKind]bool{
		RemediationUnset:       false,
		RemediationAuto:        true,
		RemediationReview:      true,
		RemediationManual:      false,
		RemediationUnavailable: false,
	}
	for kind, want := range fixable {
		if got := kind.IsFixable(); got != want {
			t.Errorf("%v.IsFixable() = %v, want %v", kind, got, want)
		}
	}
}

func TestFindingValidate(t *testing.T) {
	good := NewFinding("compose.ds016", "Docker socket mounted", SeverityHigh, SourceCompose, RemediationReview)
	if err := good.Validate(); err != nil {
		t.Errorf("well-formed finding failed validation: %v", err)
	}

	bad := Finding{ID: "x", Title: "t", Source: SourceCompose}
	if err := bad.Validate(); err == nil {
		t.Error("finding with unset remediation passed validation")
	}

	noSource := Finding{ID: "x", Title: "t", Remediation: RemediationAuto}
	if err := noSource.Validate(); err == nil {
		t.Error("finding with unset source passed validation")
	}
}

// The caps are published as shares of 100.
func TestAxisCapsSumTo100(t *testing.T) {
	sum := 0
	for _, def := range axisDefs {
		sum += def.cap
	}
	if sum != 100 {
		t.Errorf("axisDefs caps sum to %d, want 100", sum)
	}
}

// Name is the finding-ID prefix and axisID keys the axis a UI renders, so a
// duplicate would merge two domains.
func TestSourceKeyColumnsAreDistinct(t *testing.T) {
	assertDistinct(t, AllSources(), Source.String)
	assertDistinct(t, AllSources(), Source.Label)

	seenAxis := map[string]Source{}
	for _, def := range axisDefs {
		if prev, dup := seenAxis[def.id]; dup {
			t.Errorf("sources %q and %q share the axis ID %q", prev, def.source, def.id)
		}
		seenAxis[def.id] = def.source
	}
	if len(seenAxis) != len(AllSources()) {
		t.Errorf("%d distinct axis IDs for %d domains", len(seenAxis), len(AllSources()))
	}
}

// Label has no fallback, so a domain with a missing row fails
// TestEverySourceConstHasATableRow instead of rendering a plausible name.
func TestOnlyRealDomainsHaveLabels(t *testing.T) {
	for _, s := range []Source{SourceUnset, sourceCount, -1, 99} {
		if got := s.Label(); got != "" {
			t.Errorf("Source(%d) has label %q, but it is not a domain", int(s), got)
		}
		if s.Valid() {
			t.Errorf("Source(%d) is not a domain but reports Valid", int(s))
		}
		if got := s.String(); got != "unset" {
			t.Errorf("Source(%d).String() = %q, want unset", int(s), got)
		}
	}
}

func TestScoreCleanHostIsPerfect(t *testing.T) {
	got := ScoreReport(nil, nil)
	if got.Overall != 100 {
		t.Errorf("clean host score = %d, want 100", got.Overall)
	}
	if len(got.Axes) != len(axisDefs) {
		t.Fatalf("got %d axes, want %d", len(got.Axes), len(axisDefs))
	}
}

func TestScorePenalizesCorrectAxis(t *testing.T) {
	findings := []Finding{
		NewFinding("compose.ds001", "privileged", SeverityMedium, SourceCompose, RemediationAuto),
		NewFinding("ssh.rootlogin", "root login", SeverityHigh, SourceSSH, RemediationReview),
	}
	sb := ScoreReport(findings, nil)
	var compose, ssh ScoreAxis
	for _, ax := range sb.Axes {
		switch ax.Source {
		case SourceCompose:
			compose = ax
			if ax.Penalty <= 0 || ax.Count(SeverityMedium) != 1 {
				t.Errorf("container axis penalty=%d medium=%d", ax.Penalty, ax.Count(SeverityMedium))
			}
		case SourceSSH:
			ssh = ax
			if ax.Penalty <= 0 || ax.Count(SeverityHigh) != 1 {
				t.Errorf("ssh axis penalty=%d high=%d", ax.Penalty, ax.Count(SeverityHigh))
			}
		default:
			if ax.Penalty != 0 || ax.Score != 100 {
				t.Errorf("%s axis unexpectedly penalized: %d", ax.ID, ax.Penalty)
			}
		}
	}
	// Penalties are shares of each axis's own cap; only scores compare.
	if ssh.Score >= compose.Score {
		t.Errorf("high axis scored %d, medium axis %d; high must cost more", ssh.Score, compose.Score)
	}
	if sb.Overall >= 100 {
		t.Errorf("score should be reduced, got %d", sb.Overall)
	}
}

func TestScoreDeduplicates(t *testing.T) {
	f := NewFinding("compose.ds001", "privileged", SeverityHigh, SourceCompose, RemediationAuto, WithService("web"))
	one := ScoreReport([]Finding{f}, nil)
	two := ScoreReport([]Finding{f, f}, nil)
	if one.Overall != two.Overall {
		t.Errorf("duplicate finding changed score: %d vs %d", one.Overall, two.Overall)
	}
}

func TestScoreExcludesFixed(t *testing.T) {
	f := NewFinding("compose.ds001", "privileged", SeverityHigh, SourceCompose, RemediationAuto)
	f.Fixed = true
	if got := ScoreReport([]Finding{f}, nil).Overall; got != 100 {
		t.Errorf("fixed finding penalized score: %d", got)
	}
}

// The CVE domain is optional. Skipped, its axis is N/A and the same findings
// score lower, because the penalty is spread over fewer axes.
func TestScoreRenormalizesWhenCVESkipped(t *testing.T) {
	findings := []Finding{
		NewFinding("compose.ds016", "docker socket", SeverityHigh, SourceCompose, RemediationReview),
	}
	ranAll := map[Source]ScanState{
		SourceCompose: ScanDone, SourceSSH: ScanDone, SourceFirewall: ScanDone,
		SourceUpdates: ScanDone, SourceCVE: ScanDone,
	}
	ranNoCVE := map[Source]ScanState{
		SourceCompose: ScanDone, SourceSSH: ScanDone, SourceFirewall: ScanDone,
		SourceUpdates: ScanDone, SourceCVE: ScanSkipped,
	}

	full := ScoreReport(findings, ranAll)
	skipped := ScoreReport(findings, ranNoCVE)

	for _, ax := range skipped.Axes {
		if ax.Source == SourceCVE && ax.Applicable {
			t.Error("CVE axis should be N/A when the domain did not run")
		}
	}
	if skipped.Overall >= full.Overall {
		t.Errorf("renormalized score %d should be below full-cap score %d", skipped.Overall, full.Overall)
	}
}

func TestScoreFlagsDegradedAxis(t *testing.T) {
	states := map[Source]ScanState{SourceCompose: ScanDone, SourceCVE: ScanDegraded}
	axes := axesBySource(ScoreReport(nil, states))

	if cve := axes[SourceCVE]; !cve.Applicable || !cve.Degraded {
		t.Errorf("degraded CVE axis: applicable=%v degraded=%v, want true/true", cve.Applicable, cve.Degraded)
	}
	if compose := axes[SourceCompose]; compose.Degraded {
		t.Error("a domain that completed must not be flagged degraded")
	}
}

func TestScoreExcludesErroredAxis(t *testing.T) {
	states := map[Source]ScanState{SourceCompose: ScanDone, SourceCVE: ScanError}
	if cve := axesBySource(ScoreReport(nil, states))[SourceCVE]; cve.Applicable {
		t.Error("an errored domain's axis must be N/A")
	}
}

func TestScoreNilStatesMeansEverythingRan(t *testing.T) {
	got := ScoreReport(nil, nil)
	if !got.Applicable {
		t.Error("nil states means every domain ran, which is applicable")
	}
	for _, ax := range got.Axes {
		if !ax.Applicable || ax.Degraded {
			t.Errorf("axis %s: applicable=%v degraded=%v, want true/false", ax.ID, ax.Applicable, ax.Degraded)
		}
	}
}

func axesBySource(s ScoreBreakdown) map[Source]ScoreAxis {
	m := make(map[Source]ScoreAxis, len(s.Axes))
	for _, ax := range s.Axes {
		m[ax.Source] = ax
	}
	return m
}

// An axis pinned at 0 cannot tell a bad host from a catastrophic one.
func TestScoreDoesNotSaturateOnASecondTopFinding(t *testing.T) {
	one := ScoreReport([]Finding{
		NewFinding("cve.outdated-image", "a", SeverityHigh, SourceCVE, RemediationReview, WithService("a")),
	}, nil)
	two := ScoreReport([]Finding{
		NewFinding("cve.outdated-image", "a", SeverityHigh, SourceCVE, RemediationReview, WithService("a")),
		NewFinding("cve.outdated-image", "b", SeverityHigh, SourceCVE, RemediationReview, WithService("b")),
	}, nil)

	got := func(sb ScoreBreakdown) uint8 {
		for _, ax := range sb.Axes {
			if ax.Source == SourceCVE {
				return ax.Score
			}
		}
		t.Fatal("no cve axis")
		return 0
	}
	if got(two) == 0 {
		t.Error("two High findings must not zero an axis; that is the saturation bug")
	}
	if got(two) >= got(one) {
		t.Errorf("the second High finding did not cost anything: %d then %d", got(one), got(two))
	}
}

func TestScoreIsMonotonic(t *testing.T) {
	var findings []Finding
	prev := uint8(100)
	for i := range 12 {
		findings = append(findings, NewFinding("compose.ds001", "x", SeverityHigh,
			SourceCompose, RemediationManual, WithService(string(rune('a'+i)))))
		got := ScoreReport(findings, nil).Overall
		if got > prev {
			t.Fatalf("adding finding %d raised the score: %d → %d", i, prev, got)
		}
		prev = got
	}
	if prev == 0 {
		t.Error("12 High findings on one axis should still leave a nonzero overall")
	}
}

// A finding with no fix is still a risk, so it costs what a fixable one does.
func TestScoreChargesUnavailableAtFullWeight(t *testing.T) {
	actionable := ScoreReport([]Finding{
		NewFinding("cve.outdated-image", "a", SeverityHigh, SourceCVE, RemediationReview),
	}, nil).Overall
	unavailable := ScoreReport([]Finding{
		NewFinding("cve.unpatched-image", "a", SeverityHigh, SourceCVE, RemediationUnavailable),
	}, nil).Overall

	if unavailable != actionable {
		t.Errorf("unavailable finding scored %d, actionable scored %d: they must cost the same",
			unavailable, actionable)
	}
}

func TestScoreSmallCapAxisIsNotZeroedByOneFinding(t *testing.T) {
	sb := ScoreReport([]Finding{
		NewFinding("fileperms.shadow", "world-readable", SeverityHigh, SourceFilePerms, RemediationManual),
	}, nil)
	for _, ax := range sb.Axes {
		if ax.Source == SourceFilePerms && ax.Score == 0 {
			t.Error("one finding zeroed the smallest axis; cap must act as a weight")
		}
	}
}

// A host the scan could not look at must not read as a perfect 100.
func TestAScoreWithNoDomainsIsNotApplicable(t *testing.T) {
	states := map[Source]ScanState{}
	for _, s := range AllSources() {
		states[s] = ScanSkipped
	}
	got := ScoreReport(nil, states)

	if got.Applicable {
		t.Error("a report where no domain ran must not be Applicable")
	}
	if got.Overall == 100 {
		t.Error("a scan that examined nothing must not read as a perfect 100")
	}
	for _, ax := range got.Axes {
		if ax.Applicable {
			t.Errorf("axis %s should be N/A when its domain was skipped", ax.ID)
		}
	}
}

func TestAScoreWithAnyDomainIsApplicable(t *testing.T) {
	states := map[Source]ScanState{}
	for _, s := range AllSources() {
		states[s] = ScanSkipped
	}
	states[SourceSSH] = ScanDone

	got := ScoreReport(nil, states)
	if !got.Applicable {
		t.Error("one domain running is enough for the overall score to mean something")
	}
	if got.Overall != 100 {
		t.Errorf("a clean host with one domain scanned should score 100, got %d", got.Overall)
	}
}
