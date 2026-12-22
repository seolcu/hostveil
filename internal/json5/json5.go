// Package json5 reads JSON5 and rewrites one value in it without disturbing
// the rest of the file. OpenClaw configs are JSON5 with many comments, which a
// round trip through encoding/json would delete.
//
// Set only replaces a value at a key path that already exists. The findings
// served here fired on a value the checker read, so the path is there.
//
// internal/compose falls back to re-encoding when it cannot prove a text edit
// correct, because yaml.v3 keeps comments. No such fallback is possible here:
// an edit that cannot be proven correct is an error, and the fix is not offered.
package json5

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// Doc is a JSON5 document with a set of pending value replacements. Nothing
// here touches disk: callers render with Bytes and decide whether to write.
type Doc struct {
	src   []byte
	spans map[string]span // dotted path -> byte extent of its value
	amb   map[string]bool // paths a literal dot in a key made ambiguous
	tree  map[string]any  // decoded form, for verification
	edits map[string]any  // dotted path -> replacement value
	order []string        // edit paths, in the order they were set
}

// Load parses src, recording where every addressable value sits in the
// original bytes.
func Load(src []byte) (*Doc, error) {
	tree, err := Decode(src)
	if err != nil {
		return nil, err
	}
	spans, amb, err := locate(src)
	if err != nil {
		return nil, fmt.Errorf("locating values: %w", err)
	}
	return &Doc{
		src:   append([]byte(nil), src...),
		spans: spans,
		amb:   amb,
		tree:  tree,
		edits: map[string]any{},
	}, nil
}

// Has reports whether a dotted path names a value this document can rewrite.
func (d *Doc) Has(path string) bool {
	if d.amb[path] {
		return false
	}
	_, ok := d.spans[path]
	return ok
}

// Set records that the value at a dotted path becomes v, which must be a value
// encoding/json can marshal. An absent path is an error, because it means the
// file changed under the fix or the finding was built wrong.
func (d *Doc) Set(path string, v any) error {
	if d.amb[path] {
		return fmt.Errorf("key path %q is ambiguous: a key in this document contains a literal '.'", path)
	}
	if _, ok := d.spans[path]; !ok {
		return fmt.Errorf("key path %q is not present in this config", path)
	}
	if _, err := json.Marshal(v); err != nil {
		return fmt.Errorf("value for %q cannot be encoded: %w", path, err)
	}
	if _, seen := d.edits[path]; !seen {
		d.order = append(d.order, path)
	}
	d.edits[path] = v
	return nil
}

// Bytes renders the document with the recorded replacements applied. The
// result is parsed again and compared with the original tree plus exactly
// those edits, and any other difference is an error.
func (d *Doc) Bytes() ([]byte, error) {
	if len(d.order) == 0 {
		return append([]byte(nil), d.src...), nil
	}

	type patch struct {
		path string
		span
		lit []byte
	}
	patches := make([]patch, 0, len(d.order))
	for _, p := range d.order {
		lit, err := json.Marshal(d.edits[p])
		if err != nil {
			return nil, fmt.Errorf("encoding value for %q: %w", p, err)
		}
		patches = append(patches, patch{path: p, span: d.spans[p], lit: lit})
	}
	// Apply back to front so an earlier patch's offsets stay valid.
	sort.Slice(patches, func(i, j int) bool {
		if patches[i].start != patches[j].start {
			return patches[i].start > patches[j].start
		}
		return patches[i].end > patches[j].end
	})
	for i := 1; i < len(patches); i++ {
		if patches[i].end > patches[i-1].start || patches[i].start == patches[i-1].start {
			return nil, fmt.Errorf("edits for %q and %q overlap and cannot both be applied", patches[i].path, patches[i-1].path)
		}
	}

	out := append([]byte(nil), d.src...)
	for i, p := range patches {
		if p.start < 0 || p.end > len(out) || p.start > p.end {
			return nil, fmt.Errorf("recorded extent for edit %d is out of range", i)
		}
		merged := make([]byte, 0, len(out)-(p.end-p.start)+len(p.lit))
		merged = append(merged, out[:p.start]...)
		merged = append(merged, p.lit...)
		merged = append(merged, out[p.end:]...)
		out = merged
	}

	want := cloneTree(d.tree)
	for _, p := range d.order {
		if err := assign(want, p, d.edits[p]); err != nil {
			return nil, err
		}
	}
	got, err := Decode(out)
	if err != nil {
		return nil, fmt.Errorf("the edited config no longer parses, so it was not written: %w", err)
	}
	if !reflect.DeepEqual(got, want) {
		return nil, fmt.Errorf("editing %s changed more than the keys it was asked to; refusing to write",
			strings.Join(d.order, ", "))
	}
	return out, nil
}

// assign writes v at a dotted path in a decoded tree, for verification only.
func assign(m map[string]any, dotted string, v any) error {
	parts := strings.Split(dotted, ".")
	cur := m
	for _, part := range parts[:len(parts)-1] {
		next, ok := cur[part].(map[string]any)
		if !ok {
			return fmt.Errorf("key path %q does not resolve to an object at %q", dotted, part)
		}
		cur = next
	}
	// Through the round trip the comparison value takes, so a Go string and a
	// decoded JSON string compare equal.
	var normalized any
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &normalized); err != nil {
		return err
	}
	cur[parts[len(parts)-1]] = normalized
	return nil
}

// clone deep-copies a decoded tree, so verification does not change the
// document's own copy.
func clone(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = clone(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = clone(val)
		}
		return out
	default:
		return v
	}
}

// cloneTree is clone with the map type the callers need.
func cloneTree(m map[string]any) map[string]any {
	c, _ := clone(m).(map[string]any)
	return c
}
