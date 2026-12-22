package core

import (
	"time"

	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/report"
)

// FormatInfo is core's copy of a report.Format, because UIs may not import
// internal/report.
type FormatInfo struct {
	ID, Label, Ext string
}

// ExportFormats lists every format Export accepts, in display order.
func ExportFormats() []FormatInfo {
	all := report.All()
	out := make([]FormatInfo, len(all))
	for i, f := range all {
		out[i] = FormatInfo{ID: f.ID, Label: f.Label, Ext: f.Ext}
	}
	return out
}

// Export renders r in the named format ("json", "sarif" or "markdown"), returning
// the bytes, a suggested filename and the MIME type.
func (e *Engine) Export(r model.Report, formatID string) (data []byte, filename, contentType string, err error) {
	data, f, err := report.Export(r, e.version, formatID)
	if err != nil {
		return nil, "", "", err
	}
	filename = "hostveil-report-" + time.Now().UTC().Format("2006-01-02") + "." + f.Ext
	return data, filename, f.ContentType, nil
}
