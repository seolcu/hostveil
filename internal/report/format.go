// Package report renders a completed model.Report into a file an operator can
// read or another program can ingest. Every UI reaches it through internal/core,
// so it must never import internal/fix, internal/history, internal/check or
// internal/compose.
package report

// Format is one export format: its ID (used in flags, query parameters and file
// extensions), label, and MIME type. The CLI, the TUI and the dashboard all
// resolve formats against this one table.
type Format struct {
	ID          string
	Label       string
	Ext         string
	ContentType string
}

var formats = []Format{
	{ID: "json", Label: "JSON", Ext: "json", ContentType: "application/json"},
	{ID: "sarif", Label: "SARIF", Ext: "sarif", ContentType: "application/sarif+json"},
	{ID: "markdown", Label: "Markdown", Ext: "md", ContentType: "text/markdown; charset=utf-8"},
}

// All lists every export format, in the order a picker should offer them.
func All() []Format {
	out := make([]Format, len(formats))
	copy(out, formats)
	return out
}

// Parse resolves a format ID such as "markdown".
func Parse(id string) (Format, bool) {
	for _, f := range formats {
		if f.ID == id {
			return f, true
		}
	}
	return Format{}, false
}
