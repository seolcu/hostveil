package web

import (
	"fmt"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

// app.js builds its severity class names from the model's names and
// abbreviations, and app.css is a static file with them typed in. A renamed
// level would render unstyled with no error.
func TestTheStylesheetStylesEverySeverityTheModelDeclares(t *testing.T) {
	sheet := readAsset(t, "app.css")

	for _, sev := range model.AllSeverities() {
		// Every place app.js builds one.
		for _, want := range []string{
			fmt.Sprintf(".finding.%s", sev.String()),       // per-finding gutter
			fmt.Sprintf(".over-chip.sev-%s", sev),          // overview chips
			fmt.Sprintf(".chip.c-%s", sev.Abbr()),          // filter chips
			fmt.Sprintf(".over-jump-row .sev.%s", sev),     // the most-severe list
			fmt.Sprintf(".rail .dom .c .%s", sev.String()), // per-domain counts on the rail
		} {
			if !strings.Contains(sheet, want) {
				t.Errorf("app.css has no rule for %q; the dashboard builds that class name "+
					"from the model at runtime, so %s renders unstyled", want, sev)
			}
		}
	}
}

// The reverse: an abbreviation changed without the stylesheet leaves a rule
// that matches nothing.
func TestNoSeverityChipRuleIsOrphaned(t *testing.T) {
	css := readAsset(t, "app.css")

	live := map[string]bool{}
	for _, sev := range model.AllSeverities() {
		live[sev.Abbr()] = true
	}

	for _, line := range strings.Split(css, "\n") {
		for _, part := range strings.Split(line, ".chip.c-") {
			if part == line {
				continue // no occurrence on this line
			}
			abbr := part
			if i := strings.IndexAny(abbr, ". {,:"); i >= 0 {
				abbr = abbr[:i]
			}
			if abbr != "" && !live[abbr] {
				t.Errorf("app.css styles .chip.c-%s and no severity abbreviates to %q, "+
					"so that rule matches nothing and some chip is unstyled", abbr, abbr)
			}
		}
	}
}
