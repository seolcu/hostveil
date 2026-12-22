// Package glyph is the one table of the symbols Hostveil's terminal interfaces
// draw, and the two sets they can be drawn from.
//
// A terminal cannot be asked which font it uses, so the Nerd set is opt-in.
// Every symbol in both sets has to be one column wide: the TUI budgets columns,
// and a wider one wraps its row.
//
// The Nerd variants come from the Font Awesome block (U+F000–U+F2FF). It is the
// oldest range in the patch set, so every patched font has it, and it stays one
// cell wide in the non-Mono builds.
package glyph

import (
	"fmt"
	"strings"
)

// Set is which of the two tables to draw from. The zero value is Plain.
type Set int

const (
	Plain Set = iota
	Nerd
)

// Symbol names one drawn thing.
type Symbol int

const (
	// Brand is the mark in the TUI's header.
	Brand Symbol = iota
	// OK marks something resolved, applied, or passing.
	OK
	// Warning heads the sentence a preview uses to say what it cannot undo.
	Warning
	// Failed, Partial and Skipped are the three ways a domain can fall
	// short, in the order coverage notices list them.
	Failed
	Partial
	Skipped
	// Cursor marks the row a picker is on.
	Cursor
)

// def is one symbol's row, with both spellings.
type def struct {
	sym   Symbol
	name  string
	plain string
	nerd  string
}

// defs is looked up by the sym column, never by position.
var defs = []def{
	// ▣ because the quadrant blocks closer to the mark are missing from many
	// monospace fonts.
	{Brand, "brand", "▣", ""},     // nf-fa-microchip
	{OK, "ok", "✓", ""},           // nf-fa-check
	{Warning, "warning", "⚠", ""}, // nf-fa-exclamation_triangle
	{Failed, "failed", "!", ""},   // nf-fa-times_circle
	{Partial, "partial", "~", ""}, // nf-fa-exclamation_circle
	{Skipped, "skipped", "·", ""}, // nf-fa-minus_circle
	{Cursor, "cursor", "›", ""},   // nf-fa-angle_right
}

// Of returns the symbol as this set spells it, or "?" for an unknown one, which
// is easier to notice than a blank cell.
func (s Set) Of(sym Symbol) string {
	for _, d := range defs {
		if d.sym != sym {
			continue
		}
		if s == Nerd {
			return d.nerd
		}
		return d.plain
	}
	return "?"
}

// String is the name --glyphs takes and the preference file holds.
func (s Set) String() string {
	if s == Nerd {
		return "nerd"
	}
	return "plain"
}

// Lookup resolves a name to a set.
func Lookup(name string) (Set, bool) {
	switch strings.TrimSpace(name) {
	case "plain":
		return Plain, true
	case "nerd":
		return Nerd, true
	}
	return Plain, false
}

// IDs lists every set name, for flag help and error messages.
func IDs() []string { return []string{"plain", "nerd"} }

type unknownSetError struct{ name string }

func (e *unknownSetError) Error() string {
	return fmt.Sprintf("unknown glyph set %q; available: %s", e.name, strings.Join(IDs(), ", "))
}
