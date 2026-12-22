package report

import "time"

// Doc is what the Markdown renderer walks, built by buildDoc.
type Doc struct {
	Title     string
	Generated time.Time
	Version   string
	// Hostname is omitted from the header when empty: os.Hostname can fail in a
	// container.
	Hostname string
	Sections []Section
}

// Section is one heading and its content. A renderer writes whichever fields
// are set, in this order.
type Section struct {
	Heading    string
	Level      int // 1 = top-level, 2 = subsection
	Paragraphs []string
	KV         []KV
	Table      *Table
	Findings   []FindingBlock
}

// KV is one labeled value.
type KV struct{ Key, Value string }

// Table is a headers-and-rows grid.
type Table struct {
	Headers []string
	Rows    [][]string
}

// FindingBlock is one finding in plain language.
type FindingBlock struct {
	Title, Domain, Service          string
	Description, HowToFix, WhyNoFix string
	// FixBenefit and FixSideEffect are empty when the finding has no
	// registered fix. Both can be set at once.
	FixBenefit, FixSideEffect string
	RemediationLabel          string
	Evidence                  []KV
}
