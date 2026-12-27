package compose

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

// Doc is a mutable, comment-preserving view of a compose file. Mutations stay in
// memory, and callers render with Bytes and decide whether to write.
//
// Re-encoding through yaml.v3 reflows untouched lines, so each mutation also
// records a minimal text edit. Bytes applies those to the original source and
// uses the result only when it is equivalent to the re-encoded tree.
type Doc struct {
	root       *yaml.Node // document node
	src        []byte     // original source, for minimal-diff rendering
	edits      []edit     // recorded text edits, in application order
	minimalOff bool       // a mutation could not be expressed as a text edit
}

type editKind int

const (
	editReplace editKind = iota // replace a scalar value in place on one line
	editInsert                  // insert whole line(s) after an anchor line
	editDelete                  // delete lines line..end inclusive
)

type edit struct {
	kind editKind
	line int    // 1-based anchor line in the original source
	col  int    // 1-based start column of the value (editReplace only)
	text string // replacement token (editReplace) or lines to insert (editInsert)
	end  int    // 1-based last line to delete (editDelete only)
}

// Load parses compose bytes into an editable Doc.
func Load(data []byte) (*Doc, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	if len(root.Content) == 0 {
		return nil, fmt.Errorf("empty compose document")
	}
	if root.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("compose file is not a YAML mapping")
	}
	return &Doc{root: &root, src: append([]byte(nil), data...)}, nil
}

// Bytes renders the document back to YAML. It prefers a minimal text edit of the
// source and falls back to a full re-encode when that is not provably equivalent.
func (d *Doc) Bytes() ([]byte, error) {
	full, err := encodeNode(d.root)
	if err != nil {
		return nil, err
	}
	// yaml.v3 can parse a document it cannot write back, such as a flow mapping
	// keyed by another mapping. A fix must never write bytes no parser can read.
	var reparsed yaml.Node
	if err := yaml.Unmarshal(full, &reparsed); err != nil {
		return nil, fmt.Errorf("re-encoded document does not parse back as YAML: %w", err)
	}
	if minimal, ok := d.minimal(full); ok {
		return minimal, nil
	}
	// The tree holds the first YAML document only, so re-encoding it would
	// delete the rest of the file.
	if hasMoreDocuments(d.src) {
		return nil, fmt.Errorf("the file holds several YAML documents and this edit would drop all but the first")
	}
	// yaml.v3 can change tags or values on re-encode (for example, dropping
	// leading blank lines in a folded scalar or quoting an anchored null key
	// into an empty string). Check both the parsed tree and the decoded value
	// so duplicate keys cannot hide a change.
	if !sameNode(d.root, &reparsed) || !sameValue(d.root, full) {
		return nil, fmt.Errorf("re-encoding this file would change values this edit does not touch")
	}
	return full, nil
}

// sameNode reports whether two YAML ASTs have the same structure, tags, anchors
// and scalar values.
func sameNode(a, b *yaml.Node) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Kind != b.Kind || a.Anchor != b.Anchor {
		return false
	}
	if a.Kind != yaml.DocumentNode && a.Kind != yaml.AliasNode {
		if a.ShortTag() != b.ShortTag() {
			return false
		}
	}
	if a.Kind == yaml.AliasNode || (a.Kind == yaml.ScalarNode && a.ShortTag() != "!!null") {
		if a.Value != b.Value {
			return false
		}
	}
	if len(a.Content) != len(b.Content) {
		return false
	}
	for i := range a.Content {
		if !sameNode(a.Content[i], b.Content[i]) {
			return false
		}
	}
	return true
}

// sameValue reports whether encoded decodes to the value root holds. A tree that
// does not decode, such as one with a duplicate key, has nothing to compare.
func sameValue(root *yaml.Node, encoded []byte) bool {
	var want, got any
	if root.Decode(&want) != nil {
		return true
	}
	return yaml.Unmarshal(encoded, &got) == nil && reflect.DeepEqual(got, want)
}

// minimal returns the text edit of the source, if it is equivalent to full.
func (d *Doc) minimal(full []byte) ([]byte, bool) {
	if d.minimalOff || len(d.edits) == 0 {
		return nil, false
	}
	minimal, ok := d.renderMinimal()
	if !ok {
		return nil, false
	}
	// Trust the minimal rendering only if, normalized by the same encoder, it
	// matches the mutated tree. That ignores blank lines and comment alignment,
	// which the encoder discards on both sides.
	var reparsed yaml.Node
	if err := yaml.Unmarshal(minimal, &reparsed); err != nil {
		return nil, false
	}
	reEnc, err := encodeNode(&reparsed)
	if err != nil {
		return nil, false
	}
	if !bytes.Equal(reEnc, full) {
		return nil, false
	}
	return minimal, true
}

// hasMoreDocuments reports whether src holds anything after its first YAML
// document, including text that does not parse.
func hasMoreDocuments(src []byte) bool {
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var n yaml.Node
	if err := dec.Decode(&n); err != nil {
		return false
	}
	return !errors.Is(dec.Decode(&n), io.EOF)
}

// encodeNode renders a node through yaml.v3 with the project's 2-space indent.
func encodeNode(n *yaml.Node) ([]byte, error) {
	var b strings.Builder
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(n); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

// renderMinimal applies the recorded edits to the source, bottom-up so that an
// insertion does not shift the anchors above it. ok is false if any edit cannot
// be applied.
func (d *Doc) renderMinimal() ([]byte, bool) {
	lines := strings.Split(string(d.src), "\n")
	es := make([]edit, len(d.edits))
	copy(es, d.edits)
	for i := 1; i < len(es); i++ {
		for j := i; j > 0 && es[j-1].line < es[j].line; j-- {
			es[j-1], es[j] = es[j], es[j-1]
		}
	}
	for _, e := range es {
		idx := e.line - 1
		if idx < 0 || idx >= len(lines) {
			return nil, false
		}
		switch e.kind {
		case editReplace:
			l := lines[idx]
			start := e.col - 1
			if start < 0 || start > len(l) {
				return nil, false
			}
			end, ok := valueEnd(l, start)
			if !ok {
				return nil, false
			}
			lines[idx] = l[:start] + e.text + l[end:]
		case editDelete:
			last := e.end - 1
			if last < idx || last >= len(lines) {
				return nil, false
			}
			lines = append(lines[:idx:idx], lines[last+1:]...)
		case editInsert:
			ins := strings.Split(e.text, "\n")
			out := make([]string, 0, len(lines)+len(ins))
			out = append(out, lines[:idx+1]...)
			out = append(out, ins...)
			out = append(out, lines[idx+1:]...)
			lines = out
		}
	}
	return []byte(strings.Join(lines, "\n")), true
}

// valueEnd returns the index just past the scalar value that starts at 0-based
// start, before any trailing spaces or "# comment". ok is false on an
// unterminated quote.
func valueEnd(line string, start int) (int, bool) {
	inSingle, inDouble := false, false
	for i := start; i < len(line); i++ {
		c := line[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			}
		case inDouble:
			if c == '"' {
				inDouble = false
			}
		case c == '\'':
			inSingle = true
		case c == '"':
			inDouble = true
		case c == ' ' || c == '\t':
			// Whitespace outside quotes ends the value.
			return i, true
		}
	}
	if inSingle || inDouble {
		return 0, false
	}
	return len(line), true
}

// service returns the editable mapping node for a named service.
func (d *Doc) service(name string) (*yaml.Node, error) {
	top := d.root.Content[0]
	if d.isAliased(top.Anchor) {
		return nil, anchorError("the document root")
	}
	services := mapGet(top, "services")
	if services == nil {
		return nil, fmt.Errorf("service %q not found", name)
	}
	if services.Kind == yaml.AliasNode {
		return nil, aliasError("services")
	}
	if services.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("service %q not found", name)
	}
	if d.isAliased(services.Anchor) {
		return nil, anchorError("services")
	}
	svc := mapGet(services, name)
	if svc == nil {
		return nil, fmt.Errorf("service %q not found", name)
	}
	if svc.Kind == yaml.AliasNode {
		return nil, aliasError("service " + name)
	}
	if svc.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("service %q is not a YAML mapping", name)
	}
	if d.isAliased(svc.Anchor) {
		return nil, anchorError("service " + name)
	}
	return svc, nil
}

// isAliased reports whether anchor is non-empty and referenced by any alias in
// the document.
func (d *Doc) isAliased(anchor string) bool {
	if anchor == "" {
		return false
	}
	return hasAlias(d.root, anchor)
}

// hasAliasedAnchor reports whether n or any node under it carries an anchor
// referenced by an alias in the document.
func (d *Doc) hasAliasedAnchor(n *yaml.Node) bool {
	if n == nil {
		return false
	}
	if d.isAliased(n.Anchor) {
		return true
	}
	for _, c := range n.Content {
		if d.hasAliasedAnchor(c) {
			return true
		}
	}
	return false
}

func (d *Doc) checkSeqEditable(svc *yaml.Node, service, key string) error {
	seq := mapGet(svc, key)
	if seq == nil {
		return nil
	}
	switch seq.Kind {
	case yaml.AliasNode:
		return aliasError(key + " of service " + service)
	case yaml.ScalarNode, yaml.SequenceNode:
		if d.isAliased(seq.Anchor) {
			return anchorError(key + " of service " + service)
		}
		return nil
	default:
		return fmt.Errorf("%s of service %q is not a YAML sequence", key, service)
	}
}

func hasAlias(n *yaml.Node, anchor string) bool {
	if n == nil {
		return false
	}
	if n.Kind == yaml.AliasNode && n.Value == anchor {
		return true
	}
	for _, c := range n.Content {
		if hasAlias(c, anchor) {
			return true
		}
	}
	return false
}

// AddSecurityOpt appends opt to a service's security_opt list, creating the list
// if needed. It is a no-op if an equivalent opt is present.
func (d *Doc) AddSecurityOpt(service, opt string) error {
	svc, err := d.service(service)
	if err != nil {
		return err
	}
	if seq := mapGet(svc, "security_opt"); seq != nil && seq.Kind == yaml.SequenceNode {
		want := normalizeSecurityOpt(opt)
		for _, item := range seq.Content {
			if item.Kind != yaml.ScalarNode {
				continue
			}
			got := normalizeSecurityOpt(item.Value)
			if got == want || (want == "no-new-privileges:true" && got == "no-new-privileges") {
				return nil
			}
		}
	}
	return d.addSeqItem(service, "security_opt", opt)
}

// addSeqItem appends item to service.<key>, creating the list if needed. It is a
// no-op if an equivalent item is present.
func (d *Doc) addSeqItem(service, key, opt string) error {
	svc, err := d.service(service)
	if err != nil {
		return err
	}
	seq := mapGet(svc, key)
	if seq == nil {
		if indent, ok := mappingChildIndent(svc); ok {
			d.recordInsertAfter(blockEndLine(svc),
				strings.Repeat(" ", indent)+key+":",
				strings.Repeat(" ", indent+2)+"- "+opt)
		} else {
			d.minimalOff = true
		}
		seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		mapSet(svc, key, seq)
		seq.Content = append(seq.Content, scalar(opt))
		return nil
	}
	if err := d.checkSeqEditable(svc, service, key); err != nil {
		return err
	}
	if seq.Kind == yaml.ScalarNode {
		// Either an empty key or the single-string form, as in `tmpfs: /run`.
		// Children added to a scalar node are not encoded.
		list := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		if seq.ShortTag() != "!!null" {
			list.Content = append(list.Content, seq)
		}
		d.minimalOff = true
		mapSet(svc, key, list)
		seq = list
	}
	for _, item := range seq.Content {
		if item.Kind == yaml.ScalarNode && normalizeOpt(item.Value) == normalizeOpt(opt) {
			return nil // already present
		}
	}
	if prefix, ok := seqItemPrefix(d.src, seq); ok {
		d.recordInsertAfter(blockEndLine(seq), prefix+opt)
	} else {
		d.minimalOff = true
	}
	seq.Content = append(seq.Content, scalar(opt))
	return nil
}

// aliasError refuses an edit under a YAML alias. The encoder writes only the
// alias name, so the change would be lost, and changing the anchor instead would
// change every other place that uses it.
func aliasError(what string) error {
	return fmt.Errorf("%s is a YAML alias, so it has to be edited by hand", what)
}

// anchorError refuses an edit to an anchored node referenced elsewhere by an
// alias, because mutating it would change every alias too.
func anchorError(what string) error {
	return fmt.Errorf("%s is shared through a YAML anchor, so it has to be edited by hand", what)
}

// SetScalar sets service.<key> to a string value.
func (d *Doc) SetScalar(service, key, value string) error {
	return d.setTyped(service, key, value, "!!str")
}

// SetBool sets service.<key> to a YAML boolean. SetScalar would have the encoder
// quote it, and compose rejects "true" where it wants true.
func (d *Doc) SetBool(service, key string, value bool) error {
	v := "false"
	if value {
		v = "true"
	}
	return d.setTyped(service, key, v, "!!bool")
}

func (d *Doc) setTyped(service, key, value, tag string) error {
	svc, err := d.service(service)
	if err != nil {
		return err
	}
	node := &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value}
	if v := mapGet(svc, key); v != nil {
		if d.hasAliasedAnchor(v) {
			return anchorError(key + " of service " + service)
		}
		if v.Kind == yaml.ScalarNode {
			style := v.Style
			if tag != "!!str" {
				style = 0 // a quoted boolean is a string
			}
			d.recordReplace(v, renderRaw(value, style))
		} else {
			d.minimalOff = true
		}
		mapSet(svc, key, node)
		return nil
	}
	if indent, ok := mappingChildIndent(svc); ok {
		d.recordInsertAfter(blockEndLine(svc), strings.Repeat(" ", indent)+key+": "+value)
	} else {
		d.minimalOff = true
	}
	mapSet(svc, key, node)
	return nil
}

// BindPortLoopback rebinds every exposed port published on hostPort to loopback,
// in both the short and the long form.
func (d *Doc) BindPortLoopback(service, hostPort string) error {
	svc, err := d.service(service)
	if err != nil {
		return err
	}
	ports := mapGet(svc, "ports")
	if ports == nil {
		return fmt.Errorf("service %q has no ports", service)
	}
	if ports.Kind == yaml.AliasNode {
		return aliasError("ports of service " + service)
	}
	if ports.Kind != yaml.SequenceNode {
		return fmt.Errorf("ports of service %q is not a YAML sequence", service)
	}
	if d.isAliased(ports.Anchor) {
		return anchorError("ports of service " + service)
	}
	rewrote := false
	for _, entry := range ports.Content {
		switch entry.Kind {
		case yaml.ScalarNode:
			if rewritten, ok := rewriteShortPort(entry.Value, hostPort); ok {
				if d.isAliased(entry.Anchor) {
					return anchorError("ports of service " + service)
				}
				d.recordReplace(entry, `"`+rewritten+`"`)
				entry.Value = rewritten
				entry.Tag = "!!str"
				entry.Style = yaml.DoubleQuotedStyle
				rewrote = true
			}
		case yaml.MappingNode:
			if hp := mapGet(entry, "published"); hp != nil && hp.Kind == yaml.ScalarNode && strings.Trim(hp.Value, `"`) == hostPort {
				hostIP := ""
				ipNode := mapGet(entry, "host_ip")
				if ipNode != nil && ipNode.Kind == yaml.ScalarNode {
					hostIP = strings.TrimSpace(ipNode.Value)
				}
				if !(Port{HostIP: hostIP, Published: true}).ExposedOnAllInterfaces() {
					continue
				}
				if d.isAliased(entry.Anchor) || d.hasAliasedAnchor(ipNode) {
					return anchorError("ports of service " + service)
				}
				loopback := "127.0.0.1"
				if strings.Contains(hostIP, ":") {
					loopback = "::1"
				}
				// Adding a key inside a list item is left to the full re-encode.
				d.minimalOff = true
				mapSet(entry, "host_ip", scalar(loopback))
				rewrote = true
			}
		}
	}
	if !rewrote {
		return fmt.Errorf("port %s not found on service %q", hostPort, service)
	}
	return nil
}

// RemoveKey deletes service.<key> and everything under it. An absent key is an
// error, because the finding said it was there.
func (d *Doc) RemoveKey(service, key string) error {
	svc, err := d.service(service)
	if err != nil {
		return err
	}
	for i := 0; i+1 < len(svc.Content); i += 2 {
		if svc.Content[i].Kind != yaml.ScalarNode || svc.Content[i].Value != key {
			continue
		}
		if d.hasAliasedAnchor(svc.Content[i]) || d.hasAliasedAnchor(svc.Content[i+1]) {
			return anchorError(key + " of service " + service)
		}
		d.recordDelete(svc.Content[i].Line, blockEndLine(svc.Content[i+1]))
		svc.Content = append(svc.Content[:i:i], svc.Content[i+2:]...)
		return nil
	}
	return fmt.Errorf("service %q has no %s", service, key)
}

// RemoveSeqItem deletes the first item of service.<key> for which match returns
// true. Removing the last item removes the key too, because an empty block
// sequence reads back as null.
func (d *Doc) RemoveSeqItem(service, key string, match func(*yaml.Node) bool) error {
	svc, err := d.service(service)
	if err != nil {
		return err
	}
	seq := mapGet(svc, key)
	if seq == nil {
		return fmt.Errorf("service %q has no %s list", service, key)
	}
	if seq.Kind == yaml.AliasNode {
		return aliasError(key + " of service " + service)
	}
	if seq.Kind != yaml.SequenceNode {
		return fmt.Errorf("service %q has no %s list", service, key)
	}
	if d.isAliased(seq.Anchor) {
		return anchorError(key + " of service " + service)
	}
	for i, item := range seq.Content {
		if !match(item) {
			continue
		}
		if len(seq.Content) == 1 {
			return d.RemoveKey(service, key)
		}
		if d.hasAliasedAnchor(item) {
			return anchorError(key + " of service " + service)
		}
		d.recordDelete(item.Line, blockEndLine(item))
		seq.Content = append(seq.Content[:i:i], seq.Content[i+1:]...)
		return nil
	}
	return fmt.Errorf("no matching %s entry on service %q", key, service)
}

// RemoveSecurityOpt deletes opt from a service's security_opt list, comparing as
// the checker does: ignoring case and spaces, with "=" equal to ":".
func (d *Doc) RemoveSecurityOpt(service, opt string) error {
	want := normalizeSecurityOpt(opt)
	return d.RemoveSeqItem(service, "security_opt", func(n *yaml.Node) bool {
		return n.Kind == yaml.ScalarNode && normalizeSecurityOpt(n.Value) == want
	})
}

// RemoveCapAdd deletes capability from a service's cap_add list. The CAP_ prefix
// is optional, as in compose.
func (d *Doc) RemoveCapAdd(service, capability string) error {
	want := capName(capability)
	return d.RemoveSeqItem(service, "cap_add", func(n *yaml.Node) bool {
		return n.Kind == yaml.ScalarNode && capName(n.Value) == want
	})
}

func capName(s string) string {
	return strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(s)), "CAP_")
}

// RemoveVolume deletes the volume whose host source is source, in either the
// short ("src:dst[:mode]") or the long (`source:`) form.
func (d *Doc) RemoveVolume(service, source string) error {
	want := HostPath(source)
	return d.RemoveSeqItem(service, "volumes", func(n *yaml.Node) bool {
		return want != "" && volumeSource(n) == want
	})
}

// SetVolumeReadOnly makes the volume whose host source is source read-only:
// `:ro` on the short form (replacing an explicit `rw`), `read_only: true` on
// the long form.
func (d *Doc) SetVolumeReadOnly(service, source string) error {
	svc, err := d.service(service)
	if err != nil {
		return err
	}
	vols := mapGet(svc, "volumes")
	if vols == nil {
		return fmt.Errorf("service %q has no volumes", service)
	}
	if vols.Kind == yaml.AliasNode {
		return aliasError("volumes of service " + service)
	}
	if vols.Kind != yaml.SequenceNode {
		return fmt.Errorf("volumes of service %q is not a YAML sequence", service)
	}
	if d.isAliased(vols.Anchor) {
		return anchorError("volumes of service " + service)
	}
	want := HostPath(source)
	for _, entry := range vols.Content {
		if want == "" || volumeSource(entry) != want {
			continue
		}
		if d.isAliased(entry.Anchor) {
			return anchorError("volumes of service " + service)
		}
		switch entry.Kind {
		case yaml.ScalarNode:
			rewritten := shortVolumeReadOnly(entry.Value)
			d.recordReplace(entry, renderRaw(rewritten, entry.Style))
			entry.Value = rewritten
			entry.Tag = "!!str"
			return nil
		case yaml.MappingNode:
			if d.hasAliasedAnchor(mapGet(entry, "read_only")) {
				return anchorError("volumes of service " + service)
			}
			// As in BindPortLoopback, the long form is left to the re-encode.
			d.minimalOff = true
			mapSet(entry, "read_only", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
			return nil
		}
	}
	return fmt.Errorf("no volume from %s on service %q", source, service)
}

// HostPath trims a trailing slash from a volume's host side, so that "/srv" and
// "/srv/" compare equal. "/" stays as it is: trimmed, it would equal an entry
// that has no host side.
func HostPath(src string) string {
	if src == "/" {
		return src
	}
	return strings.TrimSuffix(src, "/")
}

// volumeSource is a volume entry's host side as HostPath spells it, or "" for
// an entry that has none.
func volumeSource(n *yaml.Node) string {
	switch n.Kind {
	case yaml.ScalarNode:
		// Without a colon the entry is an anonymous volume and names only the
		// path inside the container.
		if src, _, ok := strings.Cut(n.Value, ":"); ok {
			return HostPath(src)
		}
	case yaml.MappingNode:
		if v := mapGet(n, "source"); v != nil && v.Kind == yaml.ScalarNode {
			return HostPath(v.Value)
		}
	}
	return ""
}

// shortVolumeReadOnly rewrites "src:dst" or "src:dst:opts" so its options
// include ro and not rw.
func shortVolumeReadOnly(v string) string {
	parts := strings.SplitN(v, ":", 3)
	if len(parts) < 3 {
		return v + ":ro"
	}
	var opts []string
	for _, o := range strings.Split(parts[2], ",") {
		if o != "rw" && o != "ro" && o != "" {
			opts = append(opts, o)
		}
	}
	opts = append([]string{"ro"}, opts...)
	return parts[0] + ":" + parts[1] + ":" + strings.Join(opts, ",")
}

// SetReadOnlyRootfs sets read_only: true and mounts a tmpfs at each of tmpfs,
// because most images fail with a read-only root and no writable /tmp.
//
// When neither key exists, both are inserted as one edit so that the minimal
// rendering keeps their order.
func (d *Doc) SetReadOnlyRootfs(service string, tmpfs []string) error {
	svc, err := d.service(service)
	if err != nil {
		return err
	}
	if mapGet(svc, "read_only") == nil && mapGet(svc, "tmpfs") == nil && len(tmpfs) > 0 {
		if indent, ok := mappingChildIndent(svc); ok {
			pad := strings.Repeat(" ", indent)
			lines := []string{pad + "read_only: true", pad + "tmpfs:"}
			for _, p := range tmpfs {
				lines = append(lines, pad+"  - "+p)
			}
			d.recordInsertAfter(blockEndLine(svc), lines...)
		} else {
			d.minimalOff = true
		}
		mapSet(svc, "read_only", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
		seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, p := range tmpfs {
			seq.Content = append(seq.Content, scalar(p))
		}
		mapSet(svc, "tmpfs", seq)
		return nil
	}
	if len(tmpfs) > 0 {
		if err := d.checkSeqEditable(svc, service, "tmpfs"); err != nil {
			return err
		}
	}
	if err := d.SetBool(service, "read_only", true); err != nil {
		return err
	}
	for _, p := range tmpfs {
		if err := d.addSeqItem(service, "tmpfs", p); err != nil {
			return err
		}
	}
	return nil
}

// recordReplace records an in-place replacement of node's scalar value. A node
// without a source position disables minimal rendering.
func (d *Doc) recordReplace(node *yaml.Node, newRaw string) {
	if node == nil || node.Line <= 0 || node.Column <= 0 {
		d.minimalOff = true
		return
	}
	d.edits = append(d.edits, edit{kind: editReplace, line: node.Line, col: node.Column, text: newRaw})
}

// recordDelete records the removal of source lines line..end.
func (d *Doc) recordDelete(line, end int) {
	if line <= 0 || end < line {
		d.minimalOff = true
		return
	}
	d.edits = append(d.edits, edit{kind: editDelete, line: line, end: end})
}

// recordInsertAfter records line(s) to insert after a 1-based anchor line.
func (d *Doc) recordInsertAfter(anchor int, lines ...string) {
	if anchor <= 0 {
		d.minimalOff = true
		return
	}
	d.edits = append(d.edits, edit{kind: editInsert, line: anchor, text: strings.Join(lines, "\n")})
}

// renderRaw renders value with the quoting style of the node it replaces.
func renderRaw(value string, style yaml.Style) string {
	switch style {
	case yaml.DoubleQuotedStyle:
		return `"` + value + `"`
	case yaml.SingleQuotedStyle:
		return "'" + value + "'"
	default:
		return value
	}
}

// mappingChildIndent returns the indentation of a mapping's children.
func mappingChildIndent(m *yaml.Node) (int, bool) {
	if m == nil || m.Kind != yaml.MappingNode || len(m.Content) == 0 {
		return 0, false
	}
	if m.Content[0].Column < 1 {
		return 0, false
	}
	return m.Content[0].Column - 1, true
}

// seqItemPrefix returns the indent and "- " of a sequence's first item, verbatim
// from the source, so that an appended item lines up with it.
func seqItemPrefix(src []byte, seq *yaml.Node) (string, bool) {
	if seq == nil || len(seq.Content) == 0 {
		return "", false
	}
	first := seq.Content[0]
	lines := strings.Split(string(src), "\n")
	if first.Line-1 < 0 || first.Line-1 >= len(lines) {
		return "", false
	}
	i := strings.Index(lines[first.Line-1], "- ")
	if i < 0 {
		return "", false // flow sequence or unusual layout; fall back
	}
	return lines[first.Line-1][:i+2], true
}

// blockEndLine returns the last source line a node's content occupies.
func blockEndLine(n *yaml.Node) int {
	if n == nil {
		return 0
	}
	max := n.Line
	for _, c := range n.Content {
		if e := blockEndLine(c); e > max {
			max = e
		}
	}
	return max
}

// rewriteShortPort turns "6379:6379", "0.0.0.0:6379:6379" or "[::]:6379:6379"
// into a loopback-bound form. ok is false if the host port does not match or the
// entry is not exposed on all interfaces.
func rewriteShortPort(value, hostPort string) (string, bool) {
	proto := ""
	base := value
	if i := strings.LastIndex(value, "/"); i >= 0 {
		base, proto = value[:i], value[i:]
	}
	if strings.HasPrefix(base, "[") {
		closeIdx := strings.IndexByte(base, ']')
		if closeIdx < 0 || closeIdx+1 >= len(base) || base[closeIdx+1] != ':' {
			return "", false
		}
		hostIP := base[1:closeIdx]
		rest := strings.Split(base[closeIdx+2:], ":")
		if len(rest) != 2 || rest[0] != hostPort {
			return "", false
		}
		if !(Port{HostIP: hostIP, Published: true}).ExposedOnAllInterfaces() {
			return "", false
		}
		return "[::1]:" + rest[0] + ":" + rest[1] + proto, true
	}
	parts := strings.Split(base, ":")
	switch len(parts) {
	case 2:
		if parts[0] != hostPort {
			return "", false
		}
		return "127.0.0.1:" + parts[0] + ":" + parts[1] + proto, true
	case 3:
		if parts[1] != hostPort {
			return "", false
		}
		if !(Port{HostIP: parts[0], Published: true}).ExposedOnAllInterfaces() {
			return "", false
		}
		return "127.0.0.1:" + parts[1] + ":" + parts[2] + proto, true
	default:
		return "", false
	}
}

// mapGet returns the value node for key in a mapping node, or nil.
func mapGet(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Kind == yaml.ScalarNode && m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// mapSet sets key to val in a mapping node, replacing or appending.
func mapSet(m *yaml.Node, key string, val *yaml.Node) {
	if m == nil || m.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Kind == yaml.ScalarNode && m.Content[i].Value == key {
			m.Content[i+1] = val
			return
		}
	}
	m.Content = append(m.Content, scalar(key), val)
}

func scalar(v string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v}
}

func normalizeOpt(s string) string {
	return strings.ReplaceAll(strings.TrimSpace(s), " ", "")
}

func normalizeSecurityOpt(s string) string {
	return strings.ReplaceAll(strings.ToLower(normalizeOpt(s)), "=", ":")
}
