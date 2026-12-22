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
	// complete means it also covered all of its ground; see Complete.
	complete bool
}

// scanStateDefs describes the enum once. Lookups are keyed by the state
// column; see enum.go.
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

// Ran reports whether the checker executed and contributed to scoring.
func (s ScanState) Ran() bool {
	return scanStateIndex[s].ran
}

// AllScanStates lists every state in declaration order.
func AllScanStates() []ScanState {
	return columnOf(scanStateDefs, func(d scanStateDef) ScanState { return d.state })
}

var scanStateByName = nameIndex(scanStateDefs,
	func(d scanStateDef) ScanState { return d.state },
	func(d scanStateDef) string { return d.name })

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

// Complete reports whether the checker covered all of its ground. Anything
// that claims absence must ask this instead of Ran: a degraded domain is
// scored, but it has not established that something is gone.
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

// ScanEvent is streamed as each checker changes state.
type ScanEvent struct {
	Source Source    `json:"source"`
	State  ScanState `json:"state"`
	Reason string    `json:"reason,omitempty"`
}

// Report is a snapshot of a scan, and what the engine hands to every UI.
type Report struct {
	Findings []Finding      `json:"findings"`
	Score    ScoreBreakdown `json:"score"`
	Domains  []DomainResult `json:"domains"`
}

// IncompleteDomains counts the domains that did not cover all of their
// ground: skipped, degraded, or errored. Every "clean host" claim must check
// it, because finding nothing means nothing on a host that was not examined.
// A report with no domains has no scan behind it and returns 0.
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
	// Active, not !Fixed: a pending fix is still charged in the score, and
	// hiding its row would leave the number unexplained.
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

// AutoFixable returns the findings inside the filter that "fix all safe" would
// apply. Pass the filter the screen is showing, or the zero Filter for the
// whole host, so the count offered matches what is applied.
func (r Report) AutoFixable(flt Filter) []Finding { return AutoFixable(r.Select(flt)) }

// AutoFixable is the same question asked of a slice the caller already has.
func AutoFixable(findings []Finding) []Finding {
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if f.IsAutoFixable() {
			out = append(out, f)
		}
	}
	return out
}

// SortFindings orders findings by severity, then ActionRank, then source, then
// ID, for the same order in every UI. ActionRank puts the High findings that
// have a button at the top of the list.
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

// ScorePoint is one past scan's headline score, for a trend. A scan where no
// domain ran has Applicable false and must not be drawn as 0.
type ScorePoint struct {
	At         time.Time `json:"at"`
	Overall    uint8     `json:"overall"`
	Applicable bool      `json:"applicable"`
}

// Sparkline renders a score series as one line of block glyphs. Buckets span
// the fixed 0-100 range: scaling to the series' own range would draw a move
// from 71 to 73 as a steep climb. A scan with no applicable score is a gap.
func Sparkline(points []ScorePoint) string {
	// Runes, because each bar is three bytes.
	bars := []rune("▁▂▃▄▅▆▇█")
	const gap = '·'

	var b strings.Builder
	for _, p := range points {
		if !p.Applicable {
			b.WriteRune(gap)
			continue
		}
		i := int(p.Overall) * len(bars) / 100
		if i >= len(bars) {
			i = len(bars) - 1
		}
		b.WriteRune(bars[i])
	}
	return b.String()
}
