package platform

import (
	"strings"
	"unicode"
)

// StripControl removes control characters other than newline and tab from text
// that another account or a remote service can shape. A terminal would run the
// escape sequences in it.
func StripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, s)
}
