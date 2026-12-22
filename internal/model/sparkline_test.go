package model

import (
	"strings"
	"testing"
)

func point(score uint8, applicable bool) ScorePoint {
	return ScorePoint{Overall: score, Applicable: applicable}
}

func TestSparklineBucketsAgainstTheFullRange(t *testing.T) {
	// A flat series is flat, and two at different scores use different glyphs.
	low := Sparkline([]ScorePoint{point(4, true), point(4, true), point(4, true)})
	high := Sparkline([]ScorePoint{point(42, true), point(42, true), point(42, true)})
	for name, got := range map[string]string{"low": low, "high": high} {
		if len([]rune(got)) != 3 {
			t.Errorf("%s: %d glyphs for 3 points", name, len([]rune(got)))
		}
		if r := []rune(got); r[0] != r[1] || r[1] != r[2] {
			t.Errorf("%s: a flat series is not flat: %q", name, got)
		}
	}
	if low == high {
		t.Errorf("4 and 42 render identically (%q); the scale must be relative", low)
	}

	small := Sparkline([]ScorePoint{point(71, true), point(73, true)})
	full := Sparkline([]ScorePoint{point(0, true), point(100, true)})
	if small == full {
		t.Errorf("71→73 renders like 0→100 (%q)", small)
	}
}

func TestSparklineSpansTheWholeRamp(t *testing.T) {
	got := []rune(Sparkline([]ScorePoint{point(0, true), point(100, true)}))
	if got[0] != '▁' {
		t.Errorf("0 renders as %q, want the lowest bar", string(got[0]))
	}
	if got[1] != '█' {
		t.Errorf("100 renders as %q, want the highest bar", string(got[1]))
	}
	for v := 0; v <= 100; v++ {
		s := Sparkline([]ScorePoint{point(uint8(v), true)})
		if len([]rune(s)) != 1 {
			t.Fatalf("score %d produced %q", v, s)
		}
		if !strings.ContainsAny(s, "▁▂▃▄▅▆▇█") {
			t.Fatalf("score %d produced %q, which is not on the ramp", v, s)
		}
	}
}

func TestSparklineDrawsAGapForAnUnscorableScan(t *testing.T) {
	got := Sparkline([]ScorePoint{point(80, true), point(0, false), point(80, true)})
	r := []rune(got)
	if len(r) != 3 {
		t.Fatalf("got %q, want 3 glyphs", got)
	}
	if r[1] == r[0] || strings.ContainsAny(string(r[1]), "▁▂▃▄▅▆▇█") {
		t.Errorf("an unscorable scan drew a bar (%q); it must be a gap", got)
	}
	// A zero-valued point would produce the lowest bar.
	if lowest := Sparkline([]ScorePoint{point(0, true)}); string(r[1]) == lowest {
		t.Errorf("an unscorable scan renders as score 0 (%q)", got)
	}
}

func TestSparklineOfNothingIsNothing(t *testing.T) {
	if got := Sparkline(nil); got != "" {
		t.Errorf("Sparkline(nil) = %q", got)
	}
}
