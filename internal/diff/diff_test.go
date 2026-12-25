package diff

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// These tests pin the exact rendered bytes. A preview that omits a line the
// apply would write, or shows one it would not, gives the operator a false basis
// for consent.

func TestUnified(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want string
	}{
		{
			// Callers treat "" as "nothing would change".
			name: "identical inputs yield no diff",
			a:    "PermitRootLogin yes\n",
			b:    "PermitRootLogin yes\n",
			want: "",
		},
		{
			name: "identical empty inputs yield no diff",
			a:    "",
			b:    "",
			want: "",
		},
		{
			name: "pure insertion keeps surrounding lines as context",
			a:    "one\ntwo\n",
			b:    "one\ninserted\ntwo\n",
			want: "--- f\n+++ f\n@@ -1,2 +1,3 @@\n one\n+inserted\n two\n",
		},
		{
			name: "pure deletion",
			a:    "one\ngone\ntwo\n",
			b:    "one\ntwo\n",
			want: "--- f\n+++ f\n@@ -1,3 +1,2 @@\n one\n-gone\n two\n",
		},
		{
			// Delete before add, so the operator reads "was X, now Y".
			name: "replacement renders as delete then add",
			a:    "PermitRootLogin yes\n",
			b:    "PermitRootLogin no\n",
			want: "--- f\n+++ f\n@@ -1 +1 @@\n-PermitRootLogin yes\n+PermitRootLogin no\n",
		},
		{
			name: "single directive changed in a larger file",
			a:    "Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\n",
			b:    "Port 22\nPermitRootLogin no\nPasswordAuthentication yes\n",
			want: "--- f\n+++ f\n@@ -1,3 +1,3 @@\n Port 22\n-PermitRootLogin yes\n+PermitRootLogin no\n PasswordAuthentication yes\n",
		},
		{
			name: "empty original renders as all additions",
			a:    "",
			b:    "alpha\nbeta\n",
			want: "--- f\n+++ f\n@@ -0,0 +1,2 @@\n+alpha\n+beta\n",
		},
		{
			name: "empty replacement renders as all deletions",
			a:    "alpha\nbeta\n",
			b:    "",
			want: "--- f\n+++ f\n@@ -1,2 +0,0 @@\n-alpha\n-beta\n",
		},
		{
			// Both sides split to the same lines, so the final line is forced apart
			// to say which side lost its terminator.
			name: "trailing newline only difference renders both sides",
			a:    "alpha\n",
			b:    "alpha",
			want: "--- f\n+++ f\n@@ -1 +1 @@\n-alpha\n+alpha\n\\ No newline at end of file\n",
		},
		{
			// The appended text terminates the old last line, which changes it.
			name: "append to a file with no final newline",
			a:    "alpha",
			b:    "alpha\nbeta\n",
			want: "--- f\n+++ f\n@@ -1 +1,2 @@\n-alpha\n\\ No newline at end of file\n+alpha\n+beta\n",
		},
		{
			name: "cut down to a line with no final newline",
			a:    "alpha\nbeta\n",
			b:    "alpha",
			want: "--- f\n+++ f\n@@ -1,2 +1 @@\n-alpha\n-beta\n+alpha\n\\ No newline at end of file\n",
		},
		{
			// Only the last newline is stripped, so a blank final line is visible.
			name: "blank line is a content line",
			a:    "alpha\n\n",
			b:    "alpha\n",
			want: "--- f\n+++ f\n@@ -1,2 +1 @@\n alpha\n-\n",
		},
		{
			// Four unchanged lines apart: two hunks would repeat the middle lines.
			name: "changes closer than twice the context share one hunk",
			a:    "a\nk1\nk2\nk3\nk4\nb\n",
			b:    "A\nk1\nk2\nk3\nk4\nB\n",
			want: "--- f\n+++ f\n@@ -1,6 +1,6 @@\n-a\n+A\n k1\n k2\n k3\n k4\n-b\n+B\n",
		},
		{
			name: "wholly disjoint texts",
			a:    "x\ny\n",
			b:    "p\nq\n",
			want: "--- f\n+++ f\n@@ -1,2 +1,2 @@\n-x\n-y\n+p\n+q\n",
		},
		{
			// The walk consumes matches greedily, so the deletion lands at the end of
			// the run.
			name: "repeated lines match through the common run",
			a:    "dup\ndup\ndup\n",
			b:    "dup\ndup\n",
			want: "--- f\n+++ f\n@@ -1,3 +1,2 @@\n dup\n dup\n-dup\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Unified("f", tt.a, tt.b)
			if got != tt.want {
				t.Errorf("Unified(%q, %q, %q) mismatch\n got: %q\nwant: %q", "f", tt.a, tt.b, got, tt.want)
			}
		})
	}
}

// The path is the operator's only confirmation of which file will be written.
func TestUnifiedHeaderNamesTheFile(t *testing.T) {
	got := Unified("/etc/ssh/sshd_config", "a\n", "b\n")
	const wantPrefix = "--- /etc/ssh/sshd_config\n+++ /etc/ssh/sshd_config\n"
	if !strings.HasPrefix(got, wantPrefix) {
		t.Errorf("header missing or malformed:\n%s", got)
	}
}

// A transform that only adds or removes the final newline still writes different
// bytes, so the preview has to show both sides and the missing terminator.
func TestUnifiedNewlineOnlyChangeIsVisible(t *testing.T) {
	for _, tc := range []struct{ name, a, b string }{
		{"newline added", "PermitRootLogin no", "PermitRootLogin no\n"},
		{"newline removed", "PermitRootLogin no\n", "PermitRootLogin no"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Unified("/etc/ssh/sshd_config", tc.a, tc.b)
			if got == "" {
				t.Fatal("expected a non-empty diff for differing inputs")
			}
			var changed int
			for _, line := range strings.Split(got, "\n") {
				if strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "---") {
					continue
				}
				if strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
					changed++
				}
			}
			if changed != 2 {
				t.Errorf("expected the line to render on both sides, got %d changed lines:\n%s", changed, got)
			}
			if !strings.Contains(got, noNewline) {
				t.Errorf("the missing final newline is not stated:\n%s", got)
			}
		})
	}
}

// A one-line edit to a long file must show the edit and its neighbourhood only.
func TestUnifiedElidesDistantContext(t *testing.T) {
	var a, b strings.Builder
	for i := range 200 {
		fmt.Fprintf(&a, "line%d\n", i)
		if i == 100 {
			b.WriteString("changed\n")
			continue
		}
		fmt.Fprintf(&b, "line%d\n", i)
	}
	got := Unified("big.conf", a.String(), b.String())

	body := strings.Split(strings.TrimRight(got, "\n"), "\n")[2:]
	// One @@ header, 2*contextLines of context, one '-' and one '+'.
	if want := 1 + 2*contextLines + 2; len(body) != want {
		t.Errorf("hunk should be %d lines, got %d:\n%s", want, len(body), got)
	}
	if !strings.Contains(got, "@@ -98,7 +98,7 @@") {
		t.Errorf("hunk header does not locate the change at line 101:\n%s", got)
	}
	if strings.Contains(got, "line5\n") {
		t.Errorf("distant context was not elided:\n%s", got)
	}
}

func TestUnifiedSeparatesDistantChanges(t *testing.T) {
	var a, b strings.Builder
	for i := range 100 {
		fmt.Fprintf(&a, "line%d\n", i)
		switch i {
		case 10, 80:
			fmt.Fprintf(&b, "changed%d\n", i)
		default:
			fmt.Fprintf(&b, "line%d\n", i)
		}
	}
	got := Unified("big.conf", a.String(), b.String())
	if n := strings.Count(got, "@@ -"); n != 2 {
		t.Errorf("expected 2 hunks for 2 distant changes, got %d:\n%s", n, got)
	}
}

// Without the trim in lcsDiff this input would build a 4·10^10-cell table and
// run out of memory.
func TestUnifiedCostIsBoundedByTheChange(t *testing.T) {
	const lines = 200_000
	var a, b strings.Builder
	for i := range lines {
		a.WriteString("  - '8080:80'\n")
		if i == lines/2 {
			b.WriteString("  - '127.0.0.1:8080:80'\n")
			continue
		}
		b.WriteString("  - '8080:80'\n")
	}

	got := Unified("docker-compose.yml", a.String(), b.String())

	if n := strings.Count(got, "\n+  - '127.0.0.1:8080:80'"); n != 1 {
		t.Errorf("expected exactly one added line, got %d", n)
	}
	if len(got) > 1000 {
		t.Errorf("diff of a one-line change is %d bytes, want a single small hunk", len(got))
	}
}

// FuzzUnified checks that every hunk is a faithful rendering of both texts at
// the place its header names.
func FuzzUnified(f *testing.F) {
	f.Add("PermitRootLogin yes\n", "PermitRootLogin no\n")
	f.Add("", "")
	f.Add("a\nb\nc\n", "a\nc\n")
	f.Add("a\nb\n", "a\nb")
	f.Add("dup\ndup\ndup\n", "dup\n")
	f.Add("\n\n\n", "\n")
	f.Add("x", "")

	f.Fuzz(func(t *testing.T, a, b string) {
		got := Unified("p", a, b)

		if got == "" {
			if a != b {
				t.Fatalf("empty diff for differing inputs: %q vs %q", a, b)
			}
			return
		}
		if a == b {
			t.Fatalf("non-empty diff for identical inputs %q:\n%s", a, got)
		}

		// The body always ends in "\n", so Split leaves one trailing empty element.
		// An empty content line renders as " ", never "".
		lines := strings.Split(got, "\n")
		if lines[len(lines)-1] != "" {
			t.Fatalf("diff does not end in a newline: %q", got)
		}
		lines = lines[:len(lines)-1]

		if len(lines) < 2 || lines[0] != "--- p" || lines[1] != "+++ p" {
			t.Fatalf("malformed header: %q", got)
		}

		// A hunk that renders real lines at the wrong place misleads as much as a
		// missing one, so its line numbers must locate its lines in both files.
		aLines, _ := splitLines(a)
		bLines, _ := splitLines(b)

		var hunkCount int
		var claims []*hunkClaim
		var cur *hunkClaim
		flush := func() {
			if cur == nil {
				return
			}
			cur.verify(t, aLines, bLines, got)
			claims = append(claims, cur)
			cur = nil
		}
		for _, line := range lines[2:] {
			if strings.HasPrefix(line, "@@ ") {
				flush()
				hunkCount++
				cur = parseHunkHeader(t, line, got)
				continue
			}
			if cur == nil {
				t.Fatalf("body line %q before any @@ header in:\n%s", line, got)
			}
			if line == noNewline {
				cur.sawMarker = true
				continue
			}
			if line == "" {
				t.Fatalf("body line with no marker prefix: %q", got)
			}
			switch line[0] {
			case ' ':
				cur.a = append(cur.a, line[1:])
				cur.b = append(cur.b, line[1:])
			case '-':
				cur.a = append(cur.a, line[1:])
			case '+':
				cur.b = append(cur.b, line[1:])
			default:
				t.Fatalf("body line with unknown marker %q in:\n%s", line[0], got)
			}
		}
		flush()

		if hunkCount == 0 {
			t.Fatalf("differing inputs produced no hunk:\n%s", got)
		}
		// A missing terminator must be stated whenever its line is on screen, and
		// only then: a distant last line is elided with the rest of the context.
		_, aEOL := splitLines(a)
		_, bEOL := splitLines(b)
		wantMarker := (!aEOL && rendersLastLine(claims, "a", len(aLines))) ||
			(!bEOL && rendersLastLine(claims, "b", len(bLines)))
		if hasMarker := strings.Contains(got, noNewline); hasMarker != wantMarker {
			t.Fatalf("no-newline marker present=%v, want %v:\n%s", hasMarker, wantMarker, got)
		}
	})
}

// hunkClaim is one @@ header plus the lines rendered under it.
type hunkClaim struct {
	aStart, aCount int
	bStart, bCount int
	a, b           []string
	sawMarker      bool
}

func parseHunkHeader(t *testing.T, line, whole string) *hunkClaim {
	t.Helper()
	m := regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@$`).FindStringSubmatch(line)
	if m == nil {
		t.Fatalf("malformed hunk header %q in:\n%s", line, whole)
	}
	num := func(s string, def int) int {
		if s == "" {
			return def
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatalf("bad number %q in header %q", s, line)
		}
		return n
	}
	return &hunkClaim{
		aStart: num(m[1], 0), aCount: num(m[2], 1),
		bStart: num(m[3], 0), bCount: num(m[4], 1),
	}
}

// rendersLastLine reports whether any hunk's range for the given side
// reaches the file's final line.
func rendersLastLine(claims []*hunkClaim, side string, total int) bool {
	for _, h := range claims {
		start, count := h.aStart, h.aCount
		if side == "b" {
			start, count = h.bStart, h.bCount
		}
		if count > 0 && start-1+count == total {
			return true
		}
	}
	return false
}

func (h *hunkClaim) verify(t *testing.T, aLines, bLines []string, whole string) {
	t.Helper()
	check := func(side string, start, count int, got, file []string) {
		if len(got) != count {
			t.Fatalf("%s: header claims %d lines but %d rendered in:\n%s", side, count, len(got), whole)
		}
		if count == 0 {
			return
		}
		if start < 1 || start-1+count > len(file) {
			t.Fatalf("%s: hunk range %d,%d is outside the %d-line file in:\n%s",
				side, start, count, len(file), whole)
		}
		if !slices.Equal(got, file[start-1:start-1+count]) {
			t.Fatalf("%s: hunk at %d,%d renders %q but the file has %q in:\n%s",
				side, start, count, got, file[start-1:start-1+count], whole)
		}
	}
	check("original", h.aStart, h.aCount, h.a, aLines)
	check("modified", h.bStart, h.bCount, h.b, bLines)
}

// A whole-file reflow leaves nothing for the trim to match, and `fix --all
// --yes` never reads the preview, so the cap is what bounds the memory.
func TestAWholeFileReflowDoesNotBuildAHugeTable(t *testing.T) {
	const n = 4000
	a := make([]string, n)
	b := make([]string, n)
	for i := range a {
		a[i] = fmt.Sprintf("old line %d", i)
		b[i] = fmt.Sprintf("new line %d", i)
	}

	done := make(chan string, 1)
	go func() { done <- Unified("docker-compose.yml", strings.Join(a, "\n"), strings.Join(b, "\n")) }()

	select {
	case out := <-done:
		if !strings.Contains(out, "-old line 0") || !strings.Contains(out, "+new line 0") {
			t.Errorf("the degraded diff must still describe the change:\n%s", out[:min(len(out), 400)])
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Unified did not bound the LCS table for a whole-file reflow")
	}
}
