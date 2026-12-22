// Package textwidth fits text to a terminal measured in display columns. Bytes
// and runes are both wrong for that: a Hangul syllable is three bytes, one rune
// and two columns. Service names, file paths and AI answers can all be
// non-ASCII.
package textwidth

import (
	"os"
	"strconv"
	"strings"

	"github.com/mattn/go-runewidth"
)

// narrow counts East Asian Ambiguous characters ("…", "→", "±", "·") as one
// column. runewidth's default takes the width from the locale, so the same
// screen would be laid out differently under ko_KR.UTF-8.
//
// The result has to match lipgloss, which measures the TUI's rows and pads them.
// lipgloss honours RUNEWIDTH_EASTASIAN, so this does too, parsed the way
// charmbracelet/x/ansi parses it. TestTextwidthAgreesWithLipgloss in
// internal/ui/tui compares the two.
var narrow = func() *runewidth.Condition {
	c := runewidth.NewCondition()
	c.EastAsianWidth = eastAsianWidth(os.Getenv(eastAsianEnv))
	return c
}()

// eastAsianEnv is the variable go-runewidth and charmbracelet/x/ansi both read.
const eastAsianEnv = "RUNEWIDTH_EASTASIAN"

// eastAsianWidth is x/ansi's rule: only a true value turns it on.
func eastAsianWidth(v string) bool {
	ea, err := strconv.ParseBool(v)
	return err == nil && ea
}

// Of returns the number of terminal columns s occupies.
func Of(s string) int { return narrow.StringWidth(s) }

// Truncate shortens s to at most max columns, ending with an ellipsis when
// anything was removed and there is room for one. A max of zero or less yields
// the empty string.
func Truncate(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if Of(s) <= max {
		return s
	}
	if max < 4 {
		return narrow.Truncate(s, max, "")
	}
	return narrow.Truncate(s, max, "…")
}

// MinWrap is the floor Wrap applies to its width. A line that overruns the
// terminal is easier to read than one word per line.
const MinWrap = 8

// Wrap reflows s to lines of at most width columns, prefixing every line after
// the first with indent. The indent is not counted against the width. Words are
// never split, because a broken path cannot be copied; a longer word overruns.
func Wrap(s string, width int, indent string) string {
	width = max(width, MinWrap)
	words := strings.Fields(s)
	if len(words) == 0 {
		return ""
	}
	var b strings.Builder
	line := 0
	for i, w := range words {
		ww := Of(w)
		switch {
		case i == 0:
		case line+1+ww > width:
			b.WriteString("\n" + indent)
			line = 0
		default:
			b.WriteString(" ")
			line++
		}
		b.WriteString(w)
		line += ww
	}
	return b.String()
}
