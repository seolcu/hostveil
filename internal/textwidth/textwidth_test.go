package textwidth

import (
	"os"
	"strings"
	"testing"
)

// One Hangul syllable is three bytes, one rune, and two columns.
const ko = "한글은 한 글자가 두 칸을 차지하고 세 바이트입니다"

func TestOfCountsColumns(t *testing.T) {
	for _, tc := range []struct {
		s    string
		want int
	}{
		{"", 0},
		{"abc", 3},
		{"한", 2},
		{"한글", 4},
		{"a한b", 4},
	} {
		if got := Of(tc.s); got != tc.want {
			t.Errorf("Of(%q) = %d, want %d", tc.s, got, tc.want)
		}
	}
	if got, bytes := Of(ko), len(ko); got == bytes {
		t.Errorf("Of and len agree at %d on Hangul; the fixture is not exercising the bug", got)
	}
	if got, runes := Of(ko), len([]rune(ko)); got == runes {
		t.Errorf("Of and rune count agree at %d on Hangul; the fixture is not exercising the bug", got)
	}
}

// A truncated cell over its budget pushes the row past the edge of the terminal.
func TestTruncateNeverExceedsItsBudget(t *testing.T) {
	for _, s := range []string{ko, "plain ascii text that is quite long indeed", "混合 mixed 텍스트 content", "…"} {
		for _, max := range []int{0, 1, 2, 3, 4, 5, 10, 20, 40, 200} {
			got := Truncate(s, max)
			if w := Of(got); w > max {
				t.Errorf("Truncate(%q, %d) = %q, %d columns; over budget", s, max, got, w)
			}
		}
	}
}

func TestTruncateKeepsWhatFits(t *testing.T) {
	if got := Truncate("abc", 10); got != "abc" {
		t.Errorf("Truncate = %q, want the string unchanged when it fits", got)
	}
	if got := Truncate(ko, 200); got != ko {
		t.Errorf("Truncate shortened a string that already fits")
	}
	if got := Truncate("abc", 0); got != "" {
		t.Errorf("Truncate(_, 0) = %q, want empty; no room means nothing to say", got)
	}
	if got := Truncate("abcdefgh", 10); got != "abcdefgh" {
		t.Errorf("Truncate = %q, want no ellipsis when nothing was cut", got)
	}
	if got := Truncate("abcdefgh", 5); !strings.HasSuffix(got, "…") {
		t.Errorf("Truncate = %q, want an ellipsis to mark what was cut", got)
	}
}

// Counting bytes would wrap Hangul at about two-thirds of the width.
func TestWrapFillsTheWidthItIsGiven(t *testing.T) {
	const width = 40
	for _, s := range []string{ko, "the quick brown fox jumps over the lazy dog and keeps going"} {
		lines := strings.Split(Wrap(s, width, ""), "\n")
		if len(lines) < 2 {
			t.Fatalf("fixture did not wrap at width %d: %q", width, lines)
		}
		for i, l := range lines {
			if w := Of(l); w > width {
				t.Errorf("line %d is %d columns, over the %d budget: %q", i, w, width, l)
			}
		}
		// Every line but the last must be within one word of full.
		for i, l := range lines[:len(lines)-1] {
			next := strings.Fields(lines[i+1])[0]
			if Of(l)+1+Of(next) <= width {
				t.Errorf("line %d is only %d of %d columns and the next word would have fit: %q",
					i, Of(l), width, l)
			}
		}
	}
}

func TestWrapIndentsContinuationLines(t *testing.T) {
	out := Wrap("alpha beta gamma delta epsilon zeta eta theta", 20, "  ")
	lines := strings.Split(out, "\n")
	if len(lines) < 2 {
		t.Fatalf("expected a wrap: %q", out)
	}
	if strings.HasPrefix(lines[0], "  ") {
		t.Error("the first line must not be indented")
	}
	for _, l := range lines[1:] {
		if !strings.HasPrefix(l, "  ") {
			t.Errorf("continuation line not indented: %q", l)
		}
	}
}

// A path broken across lines cannot be copied.
func TestWrapDoesNotSplitAWordTooWideToFit(t *testing.T) {
	long := "/home/seolcu/프로젝트/hostveil/internal/textwidth/textwidth.go"
	out := Wrap("see "+long+" now", 10, "")
	if !strings.Contains(out, long) {
		t.Errorf("the long word was split:\n%s", out)
	}
}

func TestWrapEmptyInput(t *testing.T) {
	for _, s := range []string{"", "   ", "\t\n"} {
		if got := Wrap(s, 40, ""); got != "" {
			t.Errorf("Wrap(%q) = %q, want empty", s, got)
		}
	}
}

func TestWrapHasAMinimumWidth(t *testing.T) {
	for _, w := range []int{-10, 0, 3} {
		out := Wrap("alpha beta gamma delta", w, "")
		for _, l := range strings.Split(out, "\n") {
			if Of(l) > 8 && len(strings.Fields(l)) > 1 {
				t.Errorf("width %d produced an over-wide line: %q", w, l)
			}
		}
	}
}

// The locale must not change the layout, and the variable, which describes the
// operator's terminal, must, because lipgloss reads it too.
func TestOnlyTheVariableTurnsOnEastAsianWidth(t *testing.T) {
	for _, v := range []string{"", "0", "false", "FALSE", "ko_KR.UTF-8", "ja_JP.UTF-8", "yes", "wide"} {
		if eastAsianWidth(v) {
			t.Errorf("%s=%q turned on east-asian width; only a value that parses as true may, "+
				"or the same binary lays out differently in Seoul and Berlin", eastAsianEnv, v)
		}
	}
	for _, v := range []string{"1", "true", "TRUE", "t"} {
		if !eastAsianWidth(v) {
			t.Errorf("%s=%q did not turn on east-asian width; ignoring it means disagreeing "+
				"with lipgloss, which reads the same variable", eastAsianEnv, v)
		}
	}
}

// Written against the rule, so it holds with RUNEWIDTH_EASTASIAN=1 as well.
func TestAmbiguousWidthFollowsTheVariable(t *testing.T) {
	want := 1
	if eastAsianWidth(os.Getenv(eastAsianEnv)) {
		want = 2
	}
	// East Asian Ambiguous, and Hostveil draws all four.
	for _, s := range []string{"…", "→", "±", "·"} {
		if got := Of(s); got != want {
			t.Errorf("Of(%q) = %d, want %d with %s=%q", s, got, want, eastAsianEnv, os.Getenv(eastAsianEnv))
		}
	}
	// These are not ambiguous, while █ is, so the TUI builds a meter in
	// columns.
	for _, s := range []string{"✓", "⚠", "▚", "░"} {
		if got := Of(s); got != 1 {
			t.Errorf("Of(%q) = %d, want 1 in both modes", s, got)
		}
	}
	if got := Of("█"); got != want {
		t.Errorf("Of(%q) = %d, want %d; the filled block is ambiguous and the empty one "+
			"is not, which is the asymmetry the meter is laid out around", "█", got, want)
	}
	for _, s := range []string{"한", "漢", "あ"} {
		if got := Of(s); got != 2 {
			t.Errorf("Of(%q) = %d, want 2", s, got)
		}
	}
}
