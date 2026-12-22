// Package model holds Hostveil's pure value types: findings, severity,
// source domains, remediation classification, scoring, and the report
// snapshot returned by the engine. It has zero dependencies on other
// internal packages so every layer can import it freely.
package model

import "encoding/json"

// Severity ranks how urgent a finding is, by how much stands between an
// attacker and the problem. A lower value is more severe, so the zero value is
// High and callers must always set it.
type Severity int

const (
	// SeverityHigh: reachable or usable right now, from off-host, by someone
	// who holds nothing.
	SeverityHigh Severity = iota

	// SeverityMedium: needs a foothold, a guessed credential or a local
	// account first.
	SeverityMedium

	// SeverityLow: no known path today; it narrows what a future compromise
	// reaches.
	SeverityLow

	severityCount // sentinel; keep last
)

type severityDef struct {
	sev     Severity
	name    string // lowercase name used in reports and exports
	abbr    string // short form for width-constrained surfaces
	penalty int    // per-finding score deduction
	desc    string // one-paragraph definition, for a report's severity legend
}

// severityDefs describes the enum once. weight() divides the penalties by
// topHalves, so 8 is what makes one High finding cost half of an axis's
// remaining credit. cmd/sitegen checks the ratio against the website's prose.
var severityDefs = []severityDef{
	{SeverityHigh, "high", "high", 8,
		"Something is reachable or usable right now, from off-host, by someone who holds nothing. Nothing has to be broken first."},
	{SeverityMedium, "medium", "med", 2,
		"A boundary that gives way to a foothold, a guessed credential, or a local account. The attacker needs something they do not have yet."},
	{SeverityLow, "low", "low", 1,
		"Defence in depth. No known path today; it narrows what a future compromise reaches."},
}

var severityIndex = indexBy(severityDefs, func(d severityDef) Severity { return d.sev })

// String returns the lowercase name used in reports and exports.
func (s Severity) String() string {
	if d, ok := severityIndex[s]; ok {
		return d.name
	}
	return "unknown"
}

// Abbr returns the short lowercase form for surfaces with a width budget. The
// TUI pads its column to four characters, so none may be longer.
func (s Severity) Abbr() string {
	if d, ok := severityIndex[s]; ok {
		return d.abbr
	}
	return "?"
}

// Penalty is the numerator of the finding's weight. An unrecognised severity
// is charged as Medium, because a zero here would make it free.
func (s Severity) Penalty() int {
	if d, ok := severityIndex[s]; ok {
		return d.penalty
	}
	return 2
}

// Description is the definition of this severity level, for a report's
// severity legend.
func (s Severity) Description() string {
	if d, ok := severityIndex[s]; ok {
		return d.desc
	}
	return "Severity could not be determined."
}

// AllSeverities lists every severity, most severe first.
func AllSeverities() []Severity {
	return columnOf(severityDefs, func(d severityDef) Severity { return d.sev })
}

var severityByName = nameIndex(severityDefs,
	func(d severityDef) Severity { return d.sev },
	func(d severityDef) string { return d.name })

// legacySeverities maps names older builds wrote onto the current ones, so
// their snapshots still load. "high", "medium" and "low" were also in the
// four-level scale and mean the same level now.
//
// Integers use legacySeverityOrdinals, always read as the four-level scale: no
// release wrote an integer after the scale changed.
var legacySeverities = map[string]Severity{
	"exposed":   SeverityHigh,
	"weak":      SeverityMedium,
	"hardening": SeverityLow,
	"critical":  SeverityHigh,
}

var legacySeverityOrdinals = map[int]Severity{
	0: SeverityHigh,   // critical
	1: SeverityHigh,   // high
	2: SeverityMedium, // medium
	3: SeverityLow,    // low
}

// ParseSeverity resolves a lowercase severity name, current or legacy.
func ParseSeverity(s string) (Severity, bool) {
	if sev, ok := severityByName[s]; ok {
		return sev, true
	}
	sev, ok := legacySeverities[s]
	return sev, ok
}

// MarshalJSON writes the name. See enum.go.
func (s Severity) MarshalJSON() ([]byte, error) { return marshalEnum(s.String()) }

// UnmarshalJSON accepts a current name, a legacy name, or an ordinal of the
// four-level scale.
func (s *Severity) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		var name string
		if err := json.Unmarshal(data, &name); err != nil {
			return err
		}
		sev, ok := ParseSeverity(name)
		if !ok {
			return errUnknownEnum("severity", name)
		}
		*s = sev
		return nil
	}
	var n int
	if err := json.Unmarshal(data, &n); err != nil {
		return errEnumShape("severity", err)
	}
	sev, ok := legacySeverityOrdinals[n]
	if !ok {
		return errUnknownOrdinal("severity", n)
	}
	*s = sev
	return nil
}
