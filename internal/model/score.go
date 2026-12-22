package model

import (
	"encoding/json"
	"math"
	"slices"
	"sort"
	"strconv"
)

// ScoreBreakdown is the 0-100 security score plus its per-axis detail.
type ScoreBreakdown struct {
	Overall uint8       `json:"overall"`
	Axes    []ScoreAxis `json:"axes"`
	// Applicable is false when no domain ran at all. Overall then carries no
	// information and must not be shown as a number.
	Applicable bool `json:"applicable"`

	// AfterFixes is Overall recomputed with every fix Hostveil offers (Auto
	// and Review) treated as applied. The rest of the way to 100 is held by
	// Manual and Unavailable findings, which are charged in full: Manual
	// means the operator can still remove the risk, and discounting it would
	// flatter the host. UIs hide the figure when it equals Overall.
	AfterFixes uint8 `json:"after_fixes"`
	// AfterSafeFixes is Overall with only the Auto fixes applied and in
	// force: what "fix all safe" leaves, and the number every UI shows
	// beside the score.
	AfterSafeFixes uint8 `json:"after_safe_fixes"`

	// Left says where the points between the score and 100 are.
	Left PointsLeft `json:"left"`
}

// PointsLeft splits the points a score is short of 100 by what the operator
// can do about each part. Pending lies between the score and AfterFixes.
// Manual and Unavailable are attributed in that order, each measured with the
// previous part already won, so together they are exactly 100 - AfterFixes.
type PointsLeft struct {
	// Pending is the points that return once applied fixes take effect.
	Pending      uint8 `json:"pending"`
	PendingCount int   `json:"pending_count"`
	// Review is AfterFixes - AfterSafeFixes: what the Review fixes add.
	Review      uint8 `json:"review"`
	ReviewCount int   `json:"review_count"`
	// Manual is held by findings the operator has to fix by hand, including
	// any that were never classified.
	Manual      uint8 `json:"manual"`
	ManualCount int   `json:"manual_count"`
	// Unavailable is held by findings with no fix published yet.
	Unavailable      uint8 `json:"unavailable"`
	UnavailableCount int   `json:"unavailable_count"`
}

// Any reports whether any part of PointsLeft is worth showing.
func (p PointsLeft) Any() bool {
	return p.Pending > 0 || p.Review > 0 || p.Manual > 0 || p.Unavailable > 0
}

// ScoreAxis is one scoring dimension. Applicable is false when the axis's
// domain did not run; it is then shown as N/A and left out of the overall.
// Degraded marks an axis whose domain covered only part of its ground: it is
// scored, and every UI must show the flag. Counts has one entry per severity,
// most severe first, including zeroes.
type ScoreAxis struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Source     Source `json:"source"`
	Applicable bool   `json:"applicable"`
	Degraded   bool   `json:"degraded,omitempty"`
	Score      uint8  `json:"score"`
	// AfterFixes is Score with every fix offered on this axis applied. See
	// ScoreBreakdown.AfterFixes.
	AfterFixes uint8 `json:"after_fixes"`
	// AfterSafeFixes is this axis with only the Auto fixes applied.
	AfterSafeFixes uint8           `json:"after_safe_fixes"`
	Penalty        int             `json:"penalty"`
	MaxPenalty     int             `json:"max_penalty"`
	Counts         []SeverityCount `json:"counts"`
}

// Headroom is ScoreAxis.Headroom for the overall score.
func (b ScoreBreakdown) Headroom() (uint8, bool) {
	if !b.Applicable || b.AfterSafeFixes <= b.Overall {
		return 0, false
	}
	return b.AfterSafeFixes, true
}

// ValueText is the axis's score as every interface writes it: "N/A" when the
// domain did not run, the score with a "~" when it covered only part of its
// ground, and the bare number otherwise.
func (a ScoreAxis) ValueText() string {
	switch {
	case !a.Applicable:
		return "N/A"
	case a.Degraded:
		return strconv.Itoa(int(a.Score)) + "~"
	default:
		return strconv.Itoa(int(a.Score))
	}
}

// ValueTextWidth is the widest ValueText can be: "100~". A column budgeted for
// three clips the "~", and a degraded axis then reads as a clean 100.
const ValueTextWidth = 4

// Headroom is AfterSafeFixes and whether to show it. It is hidden when it
// equals the score and on an axis whose domain did not run.
func (a ScoreAxis) Headroom() (uint8, bool) {
	if !a.Applicable || a.AfterSafeFixes <= a.Score {
		return 0, false
	}
	return a.AfterSafeFixes, true
}

// SeverityCount is how many findings of one severity landed on an axis.
type SeverityCount struct {
	Severity Severity `json:"severity"`
	N        int      `json:"n"`
}

// Count returns how many findings of one severity landed on the axis.
func (a ScoreAxis) Count(s Severity) int {
	for _, c := range a.Counts {
		if c.Severity == s {
			return c.N
		}
	}
	return 0
}

// Findings is how many landed on the axis in total.
func (a ScoreAxis) Findings() int {
	n := 0
	for _, c := range a.Counts {
		n += c.N
	}
	return n
}

// newCounts builds the zeroed per-severity slots for one axis.
func newCounts() []SeverityCount {
	out := make([]SeverityCount, 0, len(AllSeverities()))
	for _, s := range AllSeverities() {
		out = append(out, SeverityCount{Severity: s})
	}
	return out
}

// UnmarshalJSON reads an axis, folding the four count fields older snapshots
// hold into the current three levels.
func (a *ScoreAxis) UnmarshalJSON(data []byte) error {
	type axisJSON ScoreAxis // no methods, so no recursion
	var raw struct {
		axisJSON
		Critical *int `json:"critical"`
		High     *int `json:"high"`
		Medium   *int `json:"medium"`
		Low      *int `json:"low"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*a = ScoreAxis(raw.axisJSON)
	if len(a.Counts) > 0 {
		return nil
	}
	legacy := map[Severity]int{}
	for sev, n := range map[Severity]*int{
		SeverityHigh:   raw.Critical,
		SeverityMedium: raw.Medium,
		SeverityLow:    raw.Low,
	} {
		if n != nil {
			legacy[sev] += *n
		}
	}
	if raw.High != nil {
		legacy[SeverityHigh] += *raw.High
	}
	a.Counts = newCounts()
	for i := range a.Counts {
		a.Counts[i].N = legacy[a.Counts[i].Severity]
	}
	return nil
}

type axisDef struct {
	id     string
	label  string
	source Source
	cap    int
}

// axisDefsFromSources reads the axis columns out of sourceDefs.
func axisDefsFromSources() []axisDef {
	return columnOf(sourceDefs, func(d sourceDef) axisDef {
		return axisDef{id: d.axisID, label: d.axisLabel, source: d.source, cap: d.cap}
	})
}

// axisDefs is the scoring axes, in sourceDefs order. A cap is the axis's share
// of the overall score, never a threshold, and the caps sum to 100. This is
// why they sit where they do:
//
//   - container and ssh lead: they are the largest remote surfaces.
//   - cve is next. It applies only where Docker does, and an image's patch
//     level is a slower problem than an open API.
//   - ports, firewall, updates, accounts, dockerd, proxy, proxmox and
//     agent tie. agent matches ports because both describe a service that
//     should not be reachable. dockerd matches accounts: a small rule set
//     where one member is catastrophic.
//   - systemd covers for units what container covers for compose services, but
//     no finding there is an entry by itself.
//   - sysctl and fileperms limit what a foothold can become.
var axisDefs = axisDefsFromSources()

// topHalves anchors the penalty model: one High finding takes half of whatever
// credit an axis has left (High 8/16, Medium 2/16, Low 1/16).
const topHalves = 16

// weight returns the share of an axis's remaining credit a finding takes. nth
// is which instance of its ID this is on the axis, counting from 1, and it
// divides the weight: one mistake copied into four services costs
// 1 + 1/2 + 1/3 + 1/4 of one, because the instances are not independent risks.
func weight(f Finding, nth int) float64 {
	w := float64(f.Severity.Penalty()) / topHalves
	if nth > 1 {
		w /= float64(nth)
	}
	return w
}

// ScoreReport computes the security score from findings. states is the outcome
// of each domain's checker: an axis whose domain did not run is excluded and
// the overall renormalized over the rest. A nil map means every domain ran.
func ScoreReport(findings []Finding, states map[Source]ScanState) ScoreBreakdown {
	b := scoreOnce(findings, states)

	// The projections use the same arithmetic on findings marked fixed, so
	// they cannot disagree with the score.
	offered := withFixesApplied(findings, RemediationAuto, RemediationReview)
	after := scoreOnce(offered, states)
	safe := scoreOnce(withFixesApplied(findings, RemediationAuto), states)
	b.AfterFixes = after.Overall
	b.AfterSafeFixes = safe.Overall
	for i := range b.Axes {
		b.Axes[i].AfterFixes = after.Axes[i].Score
		b.Axes[i].AfterSafeFixes = safe.Axes[i].Score
	}
	if b.Applicable {
		b.Left = pointsLeft(findings, offered, states, b.Overall, after.Overall)
		b.Left.Review = gain(after.Overall, safe.Overall)
		for _, f := range findings {
			if f.Active() && f.Remediation == RemediationReview {
				b.Left.ReviewCount++
			}
		}
	}
	return b
}

// resolveConsequences marks fixed every finding whose ResolvedBy findings are
// all fixed.
func resolveConsequences(findings []Finding) []Finding {
	fixed := make(map[string]bool, len(findings))
	for _, f := range findings {
		if !f.Active() {
			fixed[f.Key()] = true
		}
	}
	for i := range findings {
		f := &findings[i]
		if !f.Active() || len(f.ResolvedBy) == 0 {
			continue
		}
		all := true
		for _, k := range f.ResolvedBy {
			all = all && fixed[k]
		}
		if all {
			f.Fixed, f.Pending = true, false
		}
	}
	return findings
}

// pointsLeft fills PointsLeft. Each part is the same scorer run on the findings
// with one more group treated as resolved.
func pointsLeft(findings, offered []Finding, states map[Source]ScanState, score, afterFixes uint8) PointsLeft {
	var left PointsLeft

	inForce := make([]Finding, len(findings))
	copy(inForce, findings)
	for i := range inForce {
		if inForce[i].Fixed && inForce[i].Pending {
			inForce[i].Pending = false
			left.PendingCount++
		}
	}
	if left.PendingCount > 0 {
		left.Pending = gain(scoreOnce(resolveConsequences(inForce), states).Overall, score)
	}

	resolved := make([]Finding, len(offered))
	copy(resolved, offered)
	for i := range resolved {
		f := &resolved[i]
		if !f.Active() {
			continue
		}
		switch f.Remediation {
		case RemediationManual, RemediationUnset:
			f.Fixed = true
			left.ManualCount++
		case RemediationUnavailable:
			left.UnavailableCount++
		}
	}
	withManual := scoreOnce(resolved, states).Overall
	left.Manual = gain(withManual, afterFixes)
	if left.UnavailableCount > 0 {
		left.Unavailable = gain(100, withManual)
	}
	return left
}

func gain(to, from uint8) uint8 {
	if to <= from {
		return 0
	}
	return to - from
}

// withFixesApplied returns findings with every one of the given kinds marked
// fixed and in force. It is correct only after Engine.classify has resolved
// Remediation against the registry.
func withFixesApplied(findings []Finding, kinds ...RemediationKind) []Finding {
	out := slices.Clone(findings)
	for i := range out {
		if slices.Contains(kinds, out[i].Remediation) {
			out[i].Fixed = true
			out[i].Pending = false
		}
	}
	return resolveConsequences(out)
}

func scoreOnce(findings []Finding, states map[Source]ScanState) ScoreBreakdown {
	axes := make([]ScoreAxis, len(axisDefs))
	idxBySource := make(map[Source]int, len(axisDefs))
	for i, def := range axisDefs {
		st, known := states[def.source]
		axes[i] = ScoreAxis{
			ID:         def.id,
			Label:      def.label,
			Source:     def.source,
			Applicable: states == nil || st.Ran(),
			Degraded:   known && st == ScanDegraded,
			Score:      100,
			MaxPenalty: def.cap,
			Counts:     newCounts(),
		}
		idxBySource[def.source] = i
	}

	// remaining[i] is the share of axis i still standing. Findings erode it
	// multiplicatively, so many findings cannot pin it at zero.
	remaining := make([]float64, len(axes))
	for i := range remaining {
		remaining[i] = 1
	}

	seen := make(map[string]bool, len(findings))
	// Repeats of one ID on one axis are damped; see weight. The key includes
	// the axis because the same ID on two axes is two mistakes.
	type group struct {
		axis int
		id   string
	}
	groups := make(map[group][]Finding, len(findings))
	order := make([]group, 0, len(findings))
	for _, f := range findings {
		// Active, not !Fixed: a fix that is not in force has changed nothing an
		// attacker can see.
		if !f.Active() {
			continue
		}
		idx, ok := idxBySource[f.Source]
		if !ok {
			continue
		}
		if seen[f.Key()] {
			continue
		}
		seen[f.Key()] = true

		g := group{idx, f.ID}
		if _, ok := groups[g]; !ok {
			order = append(order, g)
		}
		groups[g] = append(groups[g], f)

		axis := &axes[idx]
		for i := range axis.Counts {
			if axis.Counts[i].Severity == f.Severity {
				axis.Counts[i].N++
				break
			}
		}
	}

	for _, g := range order {
		fs := groups[g]
		// Heaviest first, so the score does not depend on the order findings
		// arrive in. One ID can carry two severities, as a CVE roll-up does.
		sort.SliceStable(fs, func(i, j int) bool { return weight(fs[i], 1) > weight(fs[j], 1) })
		for n, f := range fs {
			remaining[g.axis] *= 1 - weight(f, n+1)
		}
	}

	logSum := 0.0
	ranCapSum := 0
	for i := range axes {
		lost := 1 - remaining[i]
		// Deriving the score from the rounded penalty would give a cap-6 axis only
		// seven distinct scores.
		axes[i].Score = uint8(math.Round(100 * remaining[i])) // remaining is 0-1
		axes[i].Penalty = int(math.Round(float64(axes[i].MaxPenalty) * lost))
		if axes[i].Applicable {
			// remaining is a product of factors of at least 0.5 each, so it
			// is never 0 and the logarithm is finite.
			logSum += float64(axes[i].MaxPenalty) * math.Log(remaining[i])
			ranCapSum += axes[i].MaxPenalty
		}
	}

	return ScoreBreakdown{
		Overall:    weightedGeometricMean(logSum, ranCapSum),
		Axes:       axes,
		Applicable: ranCapSum > 0,
	}
}

// weightedGeometricMean combines the axes that ran into the overall score:
// 100 × Π r_i^(c_i / Σc), where r_i is an axis's remaining fraction and c_i its
// cap. An attacker needs only one weak axis, and an arithmetic mean would let
// clean domains average away a broken one. Dividing by Σc keeps a host with
// every axis at r scoring 100·r whichever domains ran.
func weightedGeometricMean(logSum float64, ranCapSum int) uint8 {
	if ranCapSum <= 0 {
		return 0
	}
	v := math.Round(100 * math.Exp(logSum/float64(ranCapSum)))
	return uint8(max(0, min(100, v))) // bounded 0-100
}
