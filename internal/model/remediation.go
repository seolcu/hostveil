package model

// RemediationKind classifies how a finding can be fixed. The zero value is
// Unset, which offers no fix and fails Finding.Validate.
type RemediationKind int

const (
	RemediationUnset       RemediationKind = iota // 0 = unclassified and unfixable
	RemediationAuto                               // exactly one mechanical action
	RemediationReview                             // multiple independent alternatives; user picks
	RemediationManual                             // guidance only, no automatable action
	RemediationUnavailable                        // known issue, no fix exists yet (e.g. CVE with no patch)

	remediationCount // sentinel; keep last
)

type remediationDef struct {
	kind    RemediationKind
	name    string // stable lowercase name used in exports
	label   string // human-facing label shown in the UIs
	abbr    string // short form for surfaces with a width budget
	fixable bool   // Hostveil can offer to apply something
}

// remediationDefs describes the enum once. Lookups are built from the kind
// column; see enum.go.
var remediationDefs = []remediationDef{
	{RemediationUnset, "unset", "Unclassified", "?", false},
	{RemediationAuto, "auto", "Auto", "auto", true},
	{RemediationReview, "review", "Review", "review", true},
	{RemediationManual, "manual", "Manual", "manual", false},
	{RemediationUnavailable, "unavailable", "Unavailable", "n/a", false},
}

var remediationIndex = indexBy(remediationDefs, func(d remediationDef) RemediationKind { return d.kind })

// IsFixable reports whether Hostveil can offer to apply a fix. Unset,
// Manual, and Unavailable are all non-fixable.
func (r RemediationKind) IsFixable() bool {
	return remediationIndex[r].fixable
}

// Valid reports whether the kind was classified. A value outside the enum
// still passes: failing it would drop the finding from the report, while
// passing it shows the finding as "Unclassified" with no fix button.
func (r RemediationKind) Valid() bool {
	return r != RemediationUnset
}

// Abbr returns the short lowercase form for surfaces with a width budget. The
// TUI pads its column to six characters, so none may be longer.
func (r RemediationKind) Abbr() string {
	if d, ok := remediationIndex[r]; ok {
		return d.abbr
	}
	return "?"
}

// String returns the stable lowercase name used in exports.
func (r RemediationKind) String() string {
	if d, ok := remediationIndex[r]; ok {
		return d.name
	}
	return "unset"
}

// Label returns the human-facing label shown in the UIs.
func (r RemediationKind) Label() string {
	if d, ok := remediationIndex[r]; ok {
		return d.label
	}
	return "Unclassified"
}

// AllRemediationKinds lists every kind in declaration order, Unset included.
func AllRemediationKinds() []RemediationKind {
	return columnOf(remediationDefs, func(d remediationDef) RemediationKind { return d.kind })
}

var remediationByName = nameIndex(remediationDefs,
	func(d remediationDef) RemediationKind { return d.kind },
	func(d remediationDef) string { return d.name })

// MarshalJSON writes the name. See enum.go.
func (r RemediationKind) MarshalJSON() ([]byte, error) { return marshalEnum(r.String()) }

// UnmarshalJSON accepts the name or the integer older snapshots hold.
func (r *RemediationKind) UnmarshalJSON(data []byte) error {
	v, err := unmarshalEnum(data, "remediation", remediationByName, func(v RemediationKind) bool {
		_, ok := remediationIndex[v]
		return ok
	})
	if err != nil {
		return err
	}
	*r = v
	return nil
}

// actionRanks orders the kinds by what the operator can do: apply it
// unattended, apply it after reading, fix it by hand, wait for a vendor.
// Unset sorts last, because it is the kind that says nothing.
var actionRanks = map[RemediationKind]int{
	RemediationAuto:        0,
	RemediationReview:      1,
	RemediationManual:      2,
	RemediationUnavailable: 3,
	RemediationUnset:       4,
}

// ActionRank is the kind's place in actionRanks.
func (r RemediationKind) ActionRank() int {
	if n, ok := actionRanks[r]; ok {
		return n
	}
	return len(actionRanks)
}
