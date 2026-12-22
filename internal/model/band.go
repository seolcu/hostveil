package model

// Band is the health class of a 0-100 score. It runs the opposite way to a
// Severity: BandGood is the top of its range, SeverityHigh the top of its own.
// Colors and layout belong to the renderers.
type Band int

const (
	BandGood     Band = iota // 80-100
	BandFair                 // 50-79
	BandPoor                 // 25-49
	BandCritical             // 0-24
)

type bandDef struct {
	band    Band
	name    string
	min     uint8 // inclusive lower bound
	verdict string
}

// bandDefs is ordered best first. The last row must have min 0, so BandFor
// always finds a band.
var bandDefs = []bandDef{
	{BandGood, "good", 80, "in good shape"},
	{BandFair, "fair", 50, "middling"},
	{BandPoor, "poor", 25, "exposed"},
	{BandCritical, "critical", 0, "wide open"},
}

var bandIndex = indexBy(bandDefs, func(d bandDef) Band { return d.band })

// BandFor classifies a 0-100 score.
func BandFor(score uint8) Band {
	for _, d := range bandDefs {
		if score >= d.min {
			return d.band
		}
	}
	return BandCritical
}

// String returns the stable lowercase band name.
func (b Band) String() string {
	if d, ok := bandIndex[b]; ok {
		return d.name
	}
	return "critical"
}

// Bands lists every band, best first.
func Bands() []Band {
	return columnOf(bandDefs, func(d bandDef) Band { return d.band })
}

// Verdict completes "This host is …". It is here because the dashboard and the
// TUI use the same words.
func (b Band) Verdict() string {
	if d, ok := bandIndex[b]; ok {
		return d.verdict
	}
	return "unscored"
}

// Min returns the band's inclusive lower bound.
func (b Band) Min() uint8 {
	return bandIndex[b].min
}
