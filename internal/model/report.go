package model

import (
	"sort"
	"strings"
	"time"
)

// ScanState is the lifecycle state of one domain's checker during a scan.
type ScanState int

const (
	ScanPending  ScanState = iota // not started
	ScanRunning                   // checker executing
	ScanDone                      // completed successfully
	ScanSkipped                   // dependency absent (e.g. Trivy not installed)
	ScanDegraded                  // ran but produced a partial result
	ScanError                     // failed

	scanStateCount // sentinel; keep last
)

type scanStateDef struct {
	state ScanState
	name  string // lowercase state name for display and exports
	ran   bool   // executed and contributed to scoring
	// complete means it also covered all of its ground. Only ScanDegraded
	// has ran without complete, and that gap is the entire reason both
	// columns exist: see Ran and Complete below.
	complete bool
}

// scanStateDefs describes the enum once. The state is an explicit column
// and the lookup is keyed by it, never by slice position; see enum.go.
var scanStateDefs = []scanStateDef{
	{ScanPending, "pending", false, false},
	{ScanRunning, "running", false, false},
	{ScanDone, "done", true, true},
	{ScanSkipped, "skipped", false, false},
	{ScanDegraded, "degraded", true, false},
	{ScanError, "error", false, false},
}

var scanStateIndex = indexBy(scanStateDefs, func(d scanStateDef) ScanState { return d.state })

// String returns the lowercase state name for display and exports.
func (s ScanState) String() string {
	if d, ok := scanStateIndex[s]; ok {
		return d.name
	}
	return "pending"
}

// Ran reports whether the checker executed and contributed to
// scoring (Done or Degraded). Skipped/Error/Pending did not.
func (s ScanState) Ran() bool {
	return scanStateIndex[s].ran
}

// AllScanStates lists every state in declaration order. UIs that mirror
// the enum build their table from this.
func AllScanStates() []ScanState {
	return columnOf(scanStateDefs, func(d scanStateDef) ScanState { return d.state })
}

var scanStateByName = nameIndex(scanStateDefs,
	func(d scanStateDef) ScanState { return d.state },
	func(d scanStateDef) string { return d.name })

// ParseScanState resolves a lowercase state name.
func ParseScanState(s string) (ScanState, bool) {
	st, ok := scanStateByName[s]
	return st, ok
}

// MarshalJSON writes the name. See enum.go.
func (s ScanState) MarshalJSON() ([]byte, error) { return marshalEnum(s.String()) }

// UnmarshalJSON accepts the name or the integer older snapshots hold.
func (s *ScanState) UnmarshalJSON(data []byte) error {
	v, err := unmarshalEnum(data, "scan state", scanStateByName, func(v ScanState) bool {
		_, ok := scanStateIndex[v]
		return ok
	})
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Complete reports whether the checker covered all of its ground.
//
// ScanDegraded is the entire distinction between this and Ran, and the two
// are not interchangeable. Scoring asks Ran, because partial evidence still
// beats none and a degraded axis is scored with its flag set. Everything
// that makes a claim about *absence* must ask Complete instead: a checker
// that saw only half its ground has not established that anything is gone,
// and "I could not look" must never read as either answer.
//
// Both callers of this predicate used to spell it out longhand and in
// opposite directions (a three-case switch in the engine's post-fix
// re-check, a != ScanDone in the CLI's clean-host guard) which is how the
// two came to look like negations of Ran when neither is.
func (s ScanState) Complete() bool {
	return scanStateIndex[s].complete
}

// DomainResult records how one checker fared during a scan.
type DomainResult struct {
	Source       Source    `json:"source"`
	State        ScanState `json:"state"`
	Reason       string    `json:"reason,omitempty"` // why skipped/degraded/errored
	FindingCount int       `json:"finding_count"`
}

// ScanEvent is streamed as each checker changes state so UIs can render
// live per-domain progress.
type ScanEvent struct {
	Source Source    `json:"source"`
	State  ScanState `json:"state"`
	Reason string    `json:"reason,omitempty"`
}

// Report is an immutable snapshot of a completed (or in-progress) scan.
// It is the value type the engine hands to every UI.
type Report struct {
	Findings []Finding      `json:"findings"`
	Score    ScoreBreakdown `json:"score"`
	Domains  []DomainResult `json:"domains"`
}

// IncompleteDomains counts the domains that did not cover all of their
// ground: skipped, degraded, or errored.
//
// It is the guard on every "clean host" claim. Finding nothing means
// nothing unless the whole host was examined, and the two readings score
// identically while meaning opposite things. The CLI has always checked
// this; the TUI and the dashboard each said "No problems found. Clean."
// unconditionally, so a host whose every checker failed was reported
// spotless in two interfaces out of three.
//
// A report with no domains at all returns 0, and that is deliberate: it
// means "no scan behind this report" (a bare finding set, a zero-value
// model in a test), not "everything failed".
func (r Report) IncompleteDomains() int {
	n := 0
	for _, d := range r.Domains {
		if !d.State.Complete() && !d.Absent() {
			n++
		}
	}
	return n
}

// Filter selects a subset of findings for display.
type Filter struct {
	Source       Source // SourceUnset = any
	MinSeverity  *Severity
	FixableOnly  bool
	IncludeFixed bool
}

// Matches reports whether a finding passes the filter.
func (flt Filter) Matches(f Finding) bool {
	// Active, not !Fixed. A fix that is applied and not in force is still
	// charged in the score, so hiding its row would leave a number with
	// nothing behind it: the operator runs `fix --all`, the list empties,
	// and the score does not move, with no row anywhere to explain why.
	// See Finding.Pending.
	if !flt.IncludeFixed && !f.Active() {
		return false
	}
	if flt.Source != SourceUnset && f.Source != flt.Source {
		return false
	}
	if flt.MinSeverity != nil && f.Severity > *flt.MinSeverity {
		return false
	}
	if flt.FixableOnly && !f.IsFixable() {
		return false
	}
	return true
}

// Select returns the report's findings that pass the filter.
func (r Report) Select(flt Filter) []Finding {
	out := make([]Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if flt.Matches(f) {
			out = append(out, f)
		}
	}
	return out
}

// AutoFixable returns the findings inside the filter that "fix all safe"
// would apply: the unfixed ones Hostveil can apply unattended.
//
// It takes a filter because the answer depends on one, and every caller that
// counted these by hand had to decide which filter it meant without saying
// so. The TUI got it wrong in the one way that shows: its batch bar counted
// over the whole report while its `a` key applied over the filtered list, so
// narrowing to one severity left the screen offering "fix all 10 safe" and
// the key applying three. Nothing failed: the operator would have to count
// the list afterwards to notice.
//
// Pass the zero Filter for "every finding on this host", which is what the
// dashboard and the CLI's next-steps both mean.
func (r Report) AutoFixable(flt Filter) []Finding { return AutoFixable(r.Select(flt)) }

// AutoFixable is the same question asked of a slice a caller already has,
// so a renderer holding the filtered findings does not have to rebuild them
// to count what the key would apply.
// Fixed here and not Active. This is the other question (has
// Hostveil already applied a fix here) and a pending fix has. Asking Active
// would put it back in the batch, so `fix --all` would rewrite a file it
// already wrote and record a second checkpoint over unchanged content, every
// time it ran, until the operator restarted the service.
func AutoFixable(findings []Finding) []Finding {
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if f.IsAutoFixable() {
			out = append(out, f)
		}
	}
	return out
}

// SortFindings orders findings by severity (most severe first), then by
// what the operator can do about each (ActionRank: a safe fix first, no fix
// last), then source, then ID, for stable presentation across all UIs.
//
// The second key is what puts the High findings with a button at the top of
// the list. Sorted by domain alone, the first rows on the demo host were two
// Manual secrets nobody can fix from here, and the first thing anyone pressed
// opened an explanation with no fix in it.
func SortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Severity != b.Severity {
			return a.Severity < b.Severity
		}
		if ra, rb := a.Remediation.ActionRank(), b.Remediation.ActionRank(); ra != rb {
			return ra < rb
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.ID < b.ID
	})
}

// ScorePoint is one past scan's headline score, for a trend.
//
// Applicable mirrors ScoreBreakdown.Applicable and must be carried, not
// flattened to a number: a scan where every domain was skipped or failed
// has no score at all, and rendering it as 0 would draw a cliff where the
// truth is "the scan could not look". The same lie the aggregate score already
// refuses to tell, told again by a chart.
type ScorePoint struct {
	At         time.Time `json:"at"`
	Overall    uint8     `json:"overall"`
	Applicable bool      `json:"applicable"`
}

// Sparkline renders a score series as one line of block glyphs.
//
// It lives on the model because both draw
// the same picture from the same points, and a bucketing rule written twice
// is the shape that has already gone wrong here twice: the severity
// palette before internal/ui/theme, the domain table before /model.js.
// The TUI prints the string; the dashboard renders the same characters in a
// monospace span.
//
// Scores are bucketed against the fixed 0-100 range, never against the
// series' own min and max. Auto-scaling would turn a host that moved from
// 71 to 73 into a dramatic climb and one that sat at 42 all week into a
// flat line indistinguishable from a host at 4, which is a chart that lies
// about the only thing it is for.
//
// A scan with no applicable score contributes a gap. It
// is not a zero (the scan could not look) and drawing it as the lowest bucket
// would be the same lie the aggregate score refuses to tell.
func Sparkline(points []ScorePoint) string {
	// Runes: every bar is three bytes, so indexing by
	// len("▁▂▃▄▅▆▇█") would reach for element 24 of an eight-element ramp.
	bars := []rune("▁▂▃▄▅▆▇█")
	const gap = '·'

	var b strings.Builder
	for _, p := range points {
		if !p.Applicable {
			b.WriteRune(gap)
			continue
		}
		// 0 lands in the first bucket and 100 in the last; the division is
		// by 100 so a perfect score is a full bar, with the top clamped.
		i := int(p.Overall) * len(bars) / 100
		if i >= len(bars) {
			i = len(bars) - 1
		}
		b.WriteRune(bars[i])
	}
	return b.String()
}
