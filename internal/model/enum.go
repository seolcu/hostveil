package model

import (
	"encoding/json"
	"fmt"
)

// This file holds the helpers every enum table in this package is built from.
// A row is found by its enum value, never by its position: SourceUnset has no
// row, so that table sits one off from its values.

// indexBy builds a lookup from an enum table, keyed by the value each row
// describes.
func indexBy[T any, K comparable](defs []T, key func(T) K) map[K]T {
	m := make(map[K]T, len(defs))
	for _, d := range defs {
		m[key(d)] = d
	}
	return m
}

// columnOf projects one column out of an enum table, preserving row order.
func columnOf[T any, C any](defs []T, col func(T) C) []C {
	out := make([]C, len(defs))
	for i, d := range defs {
		out[i] = col(d)
	}
	return out
}

// Enums marshal as their names. Older snapshots hold bare integers, so
// unmarshalling accepts both. encoding/json uses TextMarshaler for map keys,
// so a serialized map keyed by one of these enums would need MarshalText too.

// nameIndex builds the reverse of an enum table: name to value.
func nameIndex[T any, V comparable](defs []T, val func(T) V, name func(T) string) map[string]V {
	m := make(map[string]V, len(defs))
	for _, d := range defs {
		m[name(d)] = val(d)
	}
	return m
}

// marshalEnum writes an enum as its name.
func marshalEnum(name string) ([]byte, error) { return json.Marshal(name) }

// unmarshalEnum reads an enum written either as its name or as an integer. An
// unrecognised value is an error: resolving it to the zero value would misread
// the snapshot. Severity has its own reader because its ordinals were
// remapped.
func unmarshalEnum[V ~int](data []byte, kind string, byName map[string]V, valid func(V) bool) (V, error) {
	var zero V
	if len(data) > 0 && data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return zero, err
		}
		v, ok := byName[s]
		if !ok {
			return zero, errUnknownEnum(kind, s)
		}
		return v, nil
	}
	var n int
	if err := json.Unmarshal(data, &n); err != nil {
		return zero, errEnumShape(kind, err)
	}
	if v := V(n); valid(v) {
		return v, nil
	}
	return zero, errUnknownOrdinal(kind, n)
}

func errUnknownEnum(kind, name string) error     { return fmt.Errorf("unknown %s %q", kind, name) }
func errUnknownOrdinal(kind string, n int) error { return fmt.Errorf("unknown %s %d", kind, n) }
func errEnumShape(kind string, err error) error {
	return fmt.Errorf("%s must be a name or an integer: %w", kind, err)
}
