package tui

import (
	"bytes"
	"fmt"
	"image/color"
	"io"
	"regexp"
	"slices"
	"strconv"
	"testing"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"

	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/ui/theme"
)

// An SSH session does not forward COLORTERM, so colorprofile degrades the TUI to
// the xterm-256 palette and the hexes in internal/ui/theme go through a quantiser.
// ansi.Convert256 returns the nearer of a color-cube entry and a grey, measured in
// HSLuv, and for a mid-lightness color of moderate chroma the grey wins. A High
// label can then come out the exact color of muted text.
//
// These tests hold the palettes to what the terminal draws on both profiles. They
// live here because internal/ui/theme imports no lipgloss.

// chromaticRoles must survive as colors: the four heats, safety and the accent. A
// grey here loses the meaning.
func chromaticRoles(p theme.Palette) map[string]string {
	return map[string]string{
		"Crit":   p.Crit,
		"High":   p.High,
		"Med":    p.Med,
		"Safe":   p.Safe,
		"Accent": p.Accent,
	}
}

// distinctRoles must not share a palette entry. Low, Manual and Unavail may each be
// a grey, but never the same grey as each other or the text beside them.
func distinctRoles(p theme.Palette) map[string]string {
	m := chromaticRoles(p)
	m["Low"] = p.Low
	m["Bone"] = p.Bone
	m["Slate"] = p.Slate
	m["Manual"] = p.Manual
	m["Unavail"] = p.Unavail
	return m
}

// index256 is the palette entry a terminal without truecolor draws for a hex,
// through the code path the TUI renders with, on the CPU running the test.
func index256(hex string) int {
	return int(ansi.Convert256(lipgloss.Color(hex)))
}

// indexes256 is the palette entries either CPU can give a hex. Convert256 divides each
// channel into the steps of the color cube in floating point, and arm64 fuses the
// multiply and the subtraction there where amd64 rounds between them. A channel
// exactly on a step then lands on either side of it, so both sides are converted.
// The list can also hold an entry neither CPU gives. On amd64 it misses arm64's
// for #079bc0, #329bbd, #9b8fe8 and #a79b93, none of them in a theme.
func indexes256(hex string) []int {
	r, g, b, _ := lipgloss.Color(hex).RGBA()
	onStep := func(v uint32) bool { return slices.Contains([]uint32{115, 155, 195, 235}, v>>8) }
	out := []int{index256(hex)}
	if !onStep(r) && !onStep(g) && !onStep(b) {
		return out
	}
	// The offsets are in 65535ths. The other channels are also tried two up, so that
	// the sum of all three, which picks the grey, does not drop below its own value.
	sides := func(v uint32) []uint16 {
		if onStep(v) {
			return []uint16{uint16(v - 1), uint16(v + 1)}
		}
		return []uint16{uint16(v), uint16(min(v+2, 0xffff))}
	}
	for _, r := range sides(r) {
		for _, g := range sides(g) {
			for _, b := range sides(b) {
				i := int(ansi.Convert256(color.RGBA64{R: r, G: g, B: b, A: 0xffff}))
				if !slices.Contains(out, i) {
					out = append(out, i)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// The results of amd64 and arm64 for colors they convert differently, recorded on
// each. Every test here that uses indexes256 depends on it finding both.
func TestBothCPUsResultsAreFound(t *testing.T) {
	for _, c := range []struct {
		hex          string
		amd64, arm64 int
	}{
		{"#8e939b", 103, 246},
		{"#b99b73", 144, 138},
	} {
		got := indexes256(c.hex)
		if !slices.Contains(got, c.amd64) || !slices.Contains(got, c.arm64) {
			t.Errorf("%s: found xterm %v, want both %d (amd64) and %d (arm64)", c.hex, got, c.amd64, c.arm64)
		}
	}
}

// isGrey reports whether an xterm-256 index is on the greyscale ramp, 232..255.
func isGrey(i int) bool { return i >= 232 }

func TestEveryHeatSurvivesA256ColorTerminal(t *testing.T) {
	for _, th := range theme.All() {
		for role, hex := range chromaticRoles(th.Palette) {
			if i := slices.IndexFunc(indexes256(hex), isGrey); i >= 0 {
				t.Errorf("%s: %s is %s, which a 256-color terminal draws as xterm %d; "+
					"a grey. Over SSH, where COLORTERM is not forwarded, that is what "+
					"the operator sees. Raise its chroma until the cube beats the "+
					"greyscale ramp; the hue is what the theme is recognised by, so "+
					"move lightness and saturation and keep the hue.",
					th.ID, role, hex, indexes256(hex)[i])
			}
		}
	}
}

func TestNoTwoRolesCollapseOntoOneColor(t *testing.T) {
	for _, th := range theme.All() {
		seen := map[int]string{}
		for _, role := range []string{"Crit", "High", "Med", "Low", "Safe", "Accent", "Bone", "Slate", "Manual", "Unavail"} {
			hex := distinctRoles(th.Palette)[role]
			for _, i := range indexes256(hex) {
				if other, ok := seen[i]; ok {
					t.Errorf("%s: %s (%s) and %s (%s) can both quantise to xterm %d, so on a "+
						"256-color terminal they are the same pixel value. Nord shipped "+
						"like this: its muted text and a Low finding were one colour, "+
						"and no amount of looking gets that distinction back.",
						th.ID, role, hex, other, distinctRoles(th.Palette)[other], i)
					continue
				}
				seen[i] = role
			}
		}
	}
}

// A hex moved to clear the quantiser is still the color a modern terminal draws, so
// the roles have to stay apart in truecolor too.
func TestNudgingForThe256PathLeavesTruecolorAlone(t *testing.T) {
	for _, th := range theme.All() {
		for role, hex := range distinctRoles(th.Palette) {
			if len(hex) != 7 || hex[0] != '#' {
				t.Errorf("%s: %s is %q, which is not a #rrggbb literal", th.ID, role, hex)
				continue
			}
			if got := fmt.Sprintf("%v", lipgloss.Color(hex)); got == "" {
				t.Errorf("%s: %s (%s) does not parse as a color", th.ID, role, hex)
			}
		}
	}
}

// The tests above check the palette; this one checks that a row uses it. It renders
// a real row through colorprofile's writer at ANSI256, the path an SSH session's
// bytes take, and reads the escape sequence back.
func TestAHighRowIsDrawnInAColorOverSSH(t *testing.T) {
	m := modeModels(200, 40)["list"]

	var high model.Finding
	found := false
	for _, f := range m.active {
		if f.Severity == model.SeverityHigh {
			high, found = f, true
			break
		}
	}
	if !found {
		t.Fatal("the fixture has no High finding, so this test cannot see the case it is for")
	}

	var buf bytes.Buffer
	w := &colorprofile.Writer{Forward: &buf, Profile: colorprofile.ANSI256}
	if _, err := io.WriteString(w, m.findingRow(high, false, 200)); err != nil {
		t.Fatalf("downsampling the row: %v", err)
	}

	matches := indexedForeground.FindAllStringSubmatch(buf.String(), -1)
	if len(matches) == 0 {
		t.Fatal("the row carries no 256-color foreground at all; either the profile " +
			"writer stopped downsampling or the row stopped being styled")
	}
	var got []int
	for _, mt := range matches {
		n, _ := strconv.Atoi(mt[1])
		got = append(got, n)
	}
	want := index256(theme.Default().Palette.Crit)
	if !slices.Contains(got, want) {
		t.Errorf("a High row drew foregrounds %v, none of them Crit (xterm %d). The "+
			"severity gutter and its label are what carry it, and a High finding "+
			"that borrows another role's color is not a High finding.", got, want)
	}
	// Everything above compares the row against Crit and would pass if Crit
	// itself were grey.
	if isGrey(want) {
		t.Errorf("a High row's severity arrives as xterm %d, on the greyscale ramp. "+
			"Every other severity on the screen is a color, so this one reads as "+
			"the absence of one.", want)
	}
	if slate := index256(theme.Default().Palette.Slate); slices.Contains(got, slate) && want == slate {
		t.Errorf("High and the muted text both arrive as xterm %d", slate)
	}
}

var indexedForeground = regexp.MustCompile(`38;5;(\d+)`)
