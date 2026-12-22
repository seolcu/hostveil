package glyph

import (
	"testing"

	"github.com/seolcu/hostveil/internal/textwidth"
)

// The TUI budgets columns and pads rows to them, so a wider symbol wraps its
// row. The Nerd variants are in the Private Use Area, which counts as one column
// here; this checks the layout, not what a font draws.
func TestEverySymbolIsOneColumn(t *testing.T) {
	// ▣, · and the Private Use Area are ambiguous-width, so they are wide
	// under RUNEWIDTH_EASTASIAN. The TUI measures its rows in that mode;
	// TestNoRowOverrunsItsColumn covers it.
	if textwidth.Of("·") > 1 {
		t.Skip("the operator's terminal draws the ambiguous class wide; the renderers measure there")
	}
	for _, s := range defs {
		for set, got := range map[string]string{"plain": s.plain, "nerd": s.nerd} {
			if n := textwidth.Of(got); n != 1 {
				t.Errorf("%s/%s is %d columns (%q), want 1", set, s.name, n, got)
			}
		}
	}
}

// A symbol with no row draws "?" and compiles. Iterating the table would not
// see the missing one, so this walks the const range.
func TestEverySymbolConstHasARow(t *testing.T) {
	for sym := Brand; sym <= Cursor; sym++ {
		if got := Plain.Of(sym); got == "?" {
			t.Errorf("symbol %d has no row in defs", int(sym))
		}
	}
	if got := Plain.Of(Cursor + 1); got != "?" {
		t.Errorf("an out-of-range symbol returned %q, want the ? that makes the bug visible", got)
	}
}

// Two symbols drawn with one character are a distinction the screen cannot show.
func TestSymbolsAreDistinctWithinASet(t *testing.T) {
	for _, set := range []struct {
		name string
		pick func(def) string
	}{
		{"plain", func(d def) string { return d.plain }},
		{"nerd", func(d def) string { return d.nerd }},
	} {
		seen := map[string]string{}
		for _, s := range defs {
			g := set.pick(s)
			if prev, dup := seen[g]; dup {
				t.Errorf("%s: %s and %s both draw %q", set.name, prev, s.name, g)
			}
			seen[g] = s.name
		}
	}
}

// Plain has to render on a stock font, so nothing in it may be a Private Use
// codepoint. Nerd has to stay in the Font Awesome block, which every patched
// font has at one cell wide.
func TestSetsDrawFromTheRangesTheyClaim(t *testing.T) {
	inPUA := func(s string) bool {
		for _, r := range s {
			if r >= 0xE000 && r <= 0xF8FF {
				return true
			}
		}
		return false
	}
	for _, s := range defs {
		if inPUA(s.plain) {
			t.Errorf("plain/%s is a Private Use codepoint (%q); it must render without a patched font", s.name, s.plain)
		}
		for _, r := range s.nerd {
			if r < 0xF000 || r > 0xF2FF {
				t.Errorf("nerd/%s is U+%04X, outside the Font Awesome block every Nerd Font carries", s.name, r)
			}
		}
	}
}

func TestLookupAndString(t *testing.T) {
	for _, name := range IDs() {
		s, ok := Lookup(name)
		if !ok {
			t.Fatalf("Lookup(%q) missed a listed set", name)
		}
		if s.String() != name {
			t.Errorf("Lookup(%q).String() = %q", name, s.String())
		}
	}
	if _, ok := Lookup("nerdfont"); ok {
		t.Error(`Lookup("nerdfont") resolved a set that does not exist`)
	}
	if (Set(0)) != Plain {
		t.Error("the zero Set is not Plain, so an unset field would opt a terminal in")
	}
}

// Only the flag may fail; a stale environment variable falls back.
func TestResolvePrecedence(t *testing.T) {
	for _, tc := range []struct {
		name, flag, env string
		want            Set
		wantErr         bool
	}{
		{name: "flag wins", flag: "plain", env: "nerd", want: Plain},
		{name: "env beats the default", env: "nerd", want: Nerd},
		{name: "nothing set", want: Plain},
		{name: "bad flag is an error", flag: "bogus", want: Plain, wantErr: true},
		{name: "bad env falls back to plain", env: "bogus", want: Plain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Resolve(tc.flag, tc.env)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Resolve error = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("Resolve = %v, want %v", got, tc.want)
			}
		})
	}
}
