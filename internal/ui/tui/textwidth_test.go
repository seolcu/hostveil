package tui

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"charm.land/lipgloss/v2"

	"github.com/seolcu/hostveil/internal/textwidth"
)

// padRight and the frame measure with lipgloss, while truncate and wrap measure
// with textwidth. If the two disagree, a row is cut to one budget and padded to
// another. runewidth picks its default table from LANG and LC_ALL, so textwidth
// pins an explicit condition, and this fails if the pin is removed.
func TestTextwidthAgreesWithLipgloss(t *testing.T) {
	for _, s := range []string{
		// Every non-ASCII glyph the TUI draws.
		"…", "→", "±", "·", "✓", "✗", "⚠", "▚", "─", "~",
		// And content that reaches it from the host.
		"한글 서비스 이름", "混合 mixed content", "/home/seolcu/프로젝트/hostveil",
		"plain ascii", "", "  spaced  ",
		"✓ 2 resolved   + 1 new   ~ 3 changed",
	} {
		if got, want := textwidth.Of(s), lipgloss.Width(s); got != want {
			t.Errorf("textwidth.Of(%q) = %d but lipgloss.Width = %d; "+
				"truncate and padRight would disagree about the same row", s, got, want)
		}
	}
}

// Whatever truncate returns fits the budget padRight pads to.
func TestTruncateFitsWhatPadRightPadsTo(t *testing.T) {
	for _, s := range []string{
		"한글은 한 글자가 두 칸을 차지합니다",
		"a fairly long ascii finding title that will not fit",
		"混合 mixed 텍스트 with ascii",
	} {
		for w := 0; w <= 30; w++ {
			cut := truncate(s, w)
			if got := lipgloss.Width(cut); got > w {
				t.Errorf("truncate(%q, %d) is %d columns by lipgloss; the row overflows", s, w, got)
			}
			if padded := padRight(cut, w); lipgloss.Width(padded) != w && cut != "" {
				t.Errorf("padRight(truncate(%q, %d)) is %d columns, want exactly %d",
					s, w, lipgloss.Width(padded), w)
			}
		}
	}
}

// wrap must not hand the frame a line wider than the terminal.
func TestWrapLinesFitTheTerminal(t *testing.T) {
	for _, s := range []string{
		"한글로 된 설명이 길어지면 어떻게 되는지 확인하는 문장입니다 계속 이어집니다",
		"an english description that runs on for a while and needs to be reflowed neatly",
	} {
		for _, w := range []int{20, 40, 78} {
			for _, l := range strings.Split(wrap(s, w), "\n") {
				if got := lipgloss.Width(l); got > w {
					t.Errorf("wrap(_, %d) produced a %d-column line: %q", w, got, l)
				}
			}
		}
	}
}

// eastAsianChild marks the re-exec. charmbracelet/x/ansi reads RUNEWIDTH_EASTASIAN
// in a package init, so the variable has to be set before the process starts.
const eastAsianChild = "HOSTVEIL_TEST_EASTASIAN_CHILD"

// TestTextwidthAgreesWithLipglossUnderEastAsianWidth is the same assertion with
// RUNEWIDTH_EASTASIAN set, as CJK terminal setups often do. Every ambiguous glyph is
// then two columns, and both libraries have to say so.
func TestTextwidthAgreesWithLipglossUnderEastAsianWidth(t *testing.T) {
	if os.Getenv(eastAsianChild) != "" {
		t.Run("agreement", TestTextwidthAgreesWithLipgloss)
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Skipf("cannot find the test binary to re-exec: %v", err)
	}
	cmd := exec.Command(exe, "-test.run", "TestTextwidthAgreesWithLipglossUnderEastAsianWidth", "-test.v")
	cmd.Env = append(os.Environ(), eastAsianChild+"=1", "RUNEWIDTH_EASTASIAN=true")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Errorf("under RUNEWIDTH_EASTASIAN=true the two measurements disagree:\n%s", out)
	}
	if !strings.Contains(string(out), "agreement") {
		t.Errorf("the re-exec did not run the agreement check; it would pass vacuously:\n%s", out)
	}
}
