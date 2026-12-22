package report

import (
	"fmt"
	"strings"

	"github.com/seolcu/hostveil/internal/clirender"
	"github.com/seolcu/hostveil/internal/model"
)

// Export renders r in the named format and returns the bytes with the resolved
// Format. version is the Hostveil build version.
func Export(r model.Report, version, formatID string) ([]byte, Format, error) {
	f, ok := Parse(formatID)
	if !ok {
		return nil, Format{}, fmt.Errorf("unknown export format %q (choices: %s)", formatID, formatChoices())
	}

	var out string
	var err error
	switch f.ID {
	case "json":
		// The renderers `scan --json` and `scan --sarif` use, so the output is
		// identical.
		out, err = clirender.JSON(r)
	case "sarif":
		out, err = clirender.SARIF(r, version)
	case "markdown":
		out = markdown(buildDoc(r, version))
	}
	return []byte(out), f, err
}

func formatChoices() string {
	ids := make([]string, len(formats))
	for i, f := range formats {
		ids[i] = f.ID
	}
	return strings.Join(ids, ", ")
}
