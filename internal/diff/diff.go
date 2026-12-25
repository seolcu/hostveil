// Package diff produces a compact unified diff between two texts.
//
// The output is what an operator reads before authorizing a write to a file
// like /etc/ssh/sshd_config. It must show every byte the apply would change,
// and it must not bury a one-line edit in the rest of a long file.
package diff

import (
	"fmt"
	"slices"
	"strings"
)

// contextLines is how many unchanged lines surround each change, the usual
// unified-diff default.
const contextLines = 3

// noNewline is the standard marker for a final line with no line ending.
// Without it a missing trailing newline would be invisible in the preview.
const noNewline = "\\ No newline at end of file"

// Unified returns a unified diff of a→b labeled with path. It returns the
// empty string when the inputs are identical.
func Unified(path, a, b string) string {
	if a == b {
		return ""
	}
	al, aHasEOL := splitLines(a)
	bl, bHasEOL := splitLines(b)
	ops := lcsDiff(al, bl)

	ops = splitUnterminated(ops, len(al), len(bl), aHasEOL, bHasEOL)

	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", path, path)
	for _, h := range hunks(ops) {
		writeHunk(&out, ops[h.start:h.end], len(al), len(bl), aHasEOL, bHasEOL)
	}
	return out.String()
}

// splitUnterminated turns an equal line into a delete and an add when only one
// side lacks its terminator, as git does, so each side can carry its own marker.
// Text appended to a file with no final newline changes that line too.
func splitUnterminated(ops []op, aTotal, bTotal int, aHasEOL, bHasEOL bool) []op {
	for i, o := range ops {
		if o.kind != opEqual {
			continue
		}
		if (o.aLine == aTotal && !aHasEOL) == (o.bLine == bTotal && !bHasEOL) {
			continue
		}
		// The line is the last of one side, so the ops after it are all adds or
		// all deletes. The add goes after the deletes.
		del := op{kind: opDel, line: o.line, aLine: o.aLine}
		add := op{kind: opAdd, line: o.line, bLine: o.bLine}
		rest := ops[i+1:]
		out := append(slices.Clone(ops[:i]), del)
		if len(rest) > 0 && rest[0].kind == opDel {
			return append(append(out, rest...), add)
		}
		return append(append(out, add), rest...)
	}
	return ops
}

type opKind int

const (
	opEqual opKind = iota
	opDel
	opAdd
)

type op struct {
	kind  opKind
	line  string
	aLine int // 1-based line number in a; 0 for an addition
	bLine int // 1-based line number in b; 0 for a deletion
}

func (o op) changed() bool { return o.kind != opEqual }

// splitLines splits s into lines and reports whether it ended with a newline.
// The empty string has no final line, so it reports true.
func splitLines(s string) (lines []string, hasEOL bool) {
	if s == "" {
		return nil, true
	}
	if hasEOL = strings.HasSuffix(s, "\n"); hasEOL {
		s = s[:len(s)-1]
	}
	return strings.Split(s, "\n"), hasEOL
}

// hunkRange is a half-open range of ops forming one hunk.
type hunkRange struct{ start, end int }

// hunks groups changed ops into hunks, each padded by contextLines of equal
// lines. Ranges that would touch or overlap are merged.
func hunks(ops []op) []hunkRange {
	var out []hunkRange
	for i := 0; i < len(ops); {
		if !ops[i].changed() {
			i++
			continue
		}
		// Absorb later changes while the equal run between them is short enough
		// that two hunks would repeat context.
		last := i
		for j := i + 1; j < len(ops); j++ {
			if !ops[j].changed() {
				continue
			}
			if j-last-1 > 2*contextLines {
				break
			}
			last = j
		}
		out = append(out, hunkRange{
			start: max(0, i-contextLines),
			end:   min(len(ops), last+1+contextLines),
		})
		i = last + 1
	}
	return out
}

// writeHunk emits one hunk: the @@ header, then the lines. A no-newline marker
// follows the final line of whichever side lacks a terminator.
func writeHunk(out *strings.Builder, ops []op, aTotal, bTotal int, aHasEOL, bHasEOL bool) {
	aStart, aCount, bStart, bCount := hunkBounds(ops)
	fmt.Fprintf(out, "@@ -%s +%s @@\n", rangeSpec(aStart, aCount), rangeSpec(bStart, bCount))

	for _, o := range ops {
		switch o.kind {
		case opEqual:
			fmt.Fprintf(out, " %s\n", o.line)
		case opDel:
			fmt.Fprintf(out, "-%s\n", o.line)
		case opAdd:
			fmt.Fprintf(out, "+%s\n", o.line)
		}
		// An equal line is the last of both sides, and reaches here only when
		// they agree about the terminator.
		lastOfA := o.kind != opAdd && o.aLine == aTotal
		lastOfB := o.kind != opDel && o.bLine == bTotal
		if (lastOfA && !aHasEOL) || (lastOfB && !bHasEOL) {
			fmt.Fprintf(out, "%s\n", noNewline)
		}
	}
}

// hunkBounds returns the 1-based start and the line count for each side. A side
// with no lines starts at 0, the unified-diff convention for an empty range.
func hunkBounds(ops []op) (aStart, aCount, bStart, bCount int) {
	for _, o := range ops {
		if o.kind != opAdd {
			if aStart == 0 {
				aStart = o.aLine
			}
			aCount++
		}
		if o.kind != opDel {
			if bStart == 0 {
				bStart = o.bLine
			}
			bCount++
		}
	}
	return aStart, aCount, bStart, bCount
}

func rangeSpec(start, count int) string {
	if count == 1 {
		return fmt.Sprintf("%d", start)
	}
	return fmt.Sprintf("%d,%d", start, count)
}

// lcsDiff computes edit operations for the whole of a and b, trimming the
// matching head and tail before the quadratic core.
//
// The LCS table costs O(len(a)·len(b)) memory: for a one-line change to a
// 10,000-line file that is 784 MiB, enough to exhaust a 1 GB VPS. The trimmed
// lines are pairwise equal, so they are in every LCS and the output is the same.
func lcsDiff(a, b []string) []op {
	head := 0
	for head < len(a) && head < len(b) && a[head] == b[head] {
		head++
	}
	tail := 0
	for tail < len(a)-head && tail < len(b)-head &&
		a[len(a)-1-tail] == b[len(b)-1-tail] {
		tail++
	}

	ops := make([]op, 0, head+tail+8)
	for i := 0; i < head; i++ {
		ops = append(ops, op{kind: opEqual, line: a[i], aLine: i + 1, bLine: i + 1})
	}
	// Line numbers inside the core are relative to the trimmed slices.
	for _, o := range lcsCore(a[head:len(a)-tail], b[head:len(b)-tail]) {
		if o.aLine > 0 {
			o.aLine += head
		}
		if o.bLine > 0 {
			o.bLine += head
		}
		ops = append(ops, o)
	}
	for i := 0; i < tail; i++ {
		ops = append(ops, op{
			kind:  opEqual,
			line:  a[len(a)-tail+i],
			aLine: len(a) - tail + i + 1,
			bLine: len(b) - tail + i + 1,
		})
	}
	return ops
}

// maxCoreCells caps the LCS table lcsCore builds, at roughly 80 MiB. The trim
// cannot help when internal/compose re-encodes a whole file, because nothing
// matches. Past the cap the diff becomes a whole-file replace, so that an
// expensive preview does not block a fix.
const maxCoreCells = 10_000_000

// replaceAll is the diff that deletes every line of a and adds every line of b.
func replaceAll(a, b []string) []op {
	ops := make([]op, 0, len(a)+len(b))
	for i, line := range a {
		ops = append(ops, op{kind: opDel, line: line, aLine: i + 1})
	}
	for i, line := range b {
		ops = append(ops, op{kind: opAdd, line: line, bLine: i + 1})
	}
	return ops
}

// lcsCore computes edit operations via a longest-common-subsequence table.
func lcsCore(a, b []string) []op {
	if len(a)*len(b) > maxCoreCells {
		return replaceAll(a, b)
	}
	n, m := len(a), len(b)
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	var ops []op
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case a[i] == b[j]:
			ops = append(ops, op{kind: opEqual, line: a[i], aLine: i + 1, bLine: j + 1})
			i++
			j++
		case dp[i+1][j] >= dp[i][j+1]:
			ops = append(ops, op{kind: opDel, line: a[i], aLine: i + 1})
			i++
		default:
			ops = append(ops, op{kind: opAdd, line: b[j], bLine: j + 1})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, op{kind: opDel, line: a[i], aLine: i + 1})
	}
	for ; j < m; j++ {
		ops = append(ops, op{kind: opAdd, line: b[j], bLine: j + 1})
	}
	return ops
}
