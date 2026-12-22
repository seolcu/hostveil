package model

import (
	"maps"
	"sort"
	"strings"
)

// Delta compares two scans. The four parts are disjoint: a changed finding is
// not also counted as still present.
type Delta struct {
	Resolved     []Finding       `json:"resolved"` // present before, gone now
	New          []Finding       `json:"new"`      // present now, absent before
	Changed      []FindingChange `json:"changed"`  // same finding, different substance
	StillPresent int             `json:"still_present"`
}

// FindingChange is one finding present in both scans whose substance moved. An
// aggregate such as cve.outdated-image keeps one key while the vulnerabilities
// it lists change.
type FindingChange struct {
	Previous Finding `json:"previous"`
	Current  Finding `json:"current"`
}

// ChangedEvidence returns the evidence keys whose values differ, sorted.
// Keys present on only one side count as changed.
func (c FindingChange) ChangedEvidence() []string {
	var keys []string
	seen := map[string]bool{}
	for k := range c.Previous.Evidence {
		seen[k] = true
	}
	for k := range c.Current.Evidence {
		seen[k] = true
	}
	for k := range seen {
		if c.Previous.Evidence[k] != c.Current.Evidence[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

// EvidenceSeparator joins list-valued evidence that a person reads. The space
// is required: clirender wraps on whitespace. Evidence a fix parses back uses
// PathListSeparator, because ", " occurs inside real values.
const EvidenceSeparator = ", "

// PathListSeparator joins file paths in the evidence a fix reads back. ", " is
// legal in a filename, and splitting on it would yield paths that do not exist.
// This is the ASCII unit separator, which needs no escaping.
const PathListSeparator = "\x1f"

// EvidenceListDelta reports which items entered and left a list-valued evidence
// entry, sorted.
func (c FindingChange) EvidenceListDelta(key string) (added, removed []string) {
	before := splitEvidenceList(c.Previous.Evidence[key])
	after := splitEvidenceList(c.Current.Evidence[key])
	for item := range after {
		if !before[item] {
			added = append(added, item)
		}
	}
	for item := range before {
		if !after[item] {
			removed = append(removed, item)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func splitEvidenceList(s string) map[string]bool {
	out := map[string]bool{}
	if s == "" {
		return out
	}
	for _, item := range strings.Split(s, EvidenceSeparator) {
		if item = strings.TrimSpace(item); item != "" {
			out[item] = true
		}
	}
	return out
}

// changed reports whether two findings sharing a key differ in substance.
// Description and HowToFix are ignored, because releases reword them.
func changed(prev, curr Finding) bool {
	return prev.Severity != curr.Severity || !maps.Equal(prev.Evidence, curr.Evidence)
}

// HasChanges reports whether anything changed between the two scans.
func (d Delta) HasChanges() bool {
	return len(d.Resolved) > 0 || len(d.New) > 0 || len(d.Changed) > 0
}

// ComputeDelta diffs the active findings of prev and curr by key. Only domains
// both scans ran are compared, so turning the opt-in domain on or off does not
// announce its findings as new or resolved. A report with no Domains compares
// everything.
//
// A finding missing from a domain that lost coverage since prev is left out of
// Resolved, because this scan may not have been able to see it.
func ComputeDelta(prev, curr Report) Delta {
	blind := newlyDegraded(prev, curr)
	if shared := sharedDomains(prev, curr); shared != nil {
		prev, curr = onlyDomains(prev, shared), onlyDomains(curr, shared)
	}
	prevByKey := activeByKey(prev)
	currByKey := activeByKey(curr)

	var d Delta
	for _, f := range prev.Select(Filter{}) {
		if _, still := currByKey[f.Key()]; !still && !blind[f.Source] {
			d.Resolved = append(d.Resolved, f)
		}
	}
	for _, f := range curr.Select(Filter{}) {
		before, existed := prevByKey[f.Key()]
		switch {
		case !existed:
			d.New = append(d.New, f)
		case changed(before, f):
			d.Changed = append(d.Changed, FindingChange{Previous: before, Current: f})
		default:
			d.StillPresent++
		}
	}
	return d
}

// newlyDegraded returns the domains that curr covered only in part, except those
// prev covered with the same gap.
func newlyDegraded(prev, curr Report) map[Source]bool {
	gapBefore := make(map[Source]string, len(prev.Domains))
	for _, d := range prev.Domains {
		if d.State == ScanDegraded {
			gapBefore[d.Source] = d.Reason
		}
	}
	out := map[Source]bool{}
	for _, d := range curr.Domains {
		if d.State != ScanDegraded {
			continue
		}
		if before, ok := gapBefore[d.Source]; !ok || before != d.Reason {
			out[d.Source] = true
		}
	}
	return out
}

// sharedDomains returns the domains both reports ran, or nil when either
// report lists none.
func sharedDomains(prev, curr Report) map[Source]bool {
	if len(prev.Domains) == 0 || len(curr.Domains) == 0 {
		return nil
	}
	inPrev := make(map[Source]bool, len(prev.Domains))
	for _, d := range prev.Domains {
		if d.State.Ran() {
			inPrev[d.Source] = true
		}
	}
	shared := make(map[Source]bool, len(curr.Domains))
	for _, d := range curr.Domains {
		if d.State.Ran() && inPrev[d.Source] {
			shared[d.Source] = true
		}
	}
	return shared
}

func onlyDomains(r Report, keep map[Source]bool) Report {
	out := r
	out.Findings = make([]Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if keep[f.Source] {
			out.Findings = append(out.Findings, f)
		}
	}
	return out
}

func activeByKey(r Report) map[string]Finding {
	out := make(map[string]Finding, len(r.Findings))
	for _, f := range r.Findings {
		if f.Active() {
			out[f.Key()] = f
		}
	}
	return out
}
