package platform

import (
	"strings"
	"testing"
)

// On another OS the checkers would read missing Linux tools as findings.
func TestAuditableOS(t *testing.T) {
	for _, tc := range []struct {
		goos string
		want bool
	}{
		{"linux", true},
		{"", false},
		{"darwin", false},
		{"windows", false},
		{"freebsd", false},
		{"", false},
	} {
		got, why := auditableOS(tc.goos)
		if got != tc.want {
			t.Errorf("auditableOS(%q) = %v, want %v", tc.goos, got, tc.want)
		}
		switch {
		case got && why != "":
			t.Errorf("auditableOS(%q) is auditable but gave a reason %q", tc.goos, why)
		case !got && why == "":
			t.Errorf("auditableOS(%q) is not auditable and gave no reason; the reason is what "+
				"the user sees in place of a finding", tc.goos)
		case !got && !strings.Contains(why, tc.goos):
			t.Errorf("auditableOS(%q) does not name the OS in its reason: %q", tc.goos, why)
		}
	}
}
