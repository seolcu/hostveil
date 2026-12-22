package platform

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

// TraceRunner wraps a CommandRunner and writes a line per command to w: the
// command, its duration and whether it failed. It leaves out stdout, which often
// contains environment variables, because operators paste traces into bug
// reports.
type TraceRunner struct {
	inner CommandRunner
	mu    sync.Mutex // checkers run concurrently
	w     io.Writer
}

// NewTraceRunner wraps r so every command is logged to w.
func NewTraceRunner(r CommandRunner, w io.Writer) *TraceRunner {
	return &TraceRunner{inner: r, w: w}
}

// Run executes the command and logs it with its duration and outcome.
func (t *TraceRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	start := time.Now()
	out, err := t.inner.Run(ctx, name, args...)
	t.logf("run  %s (%s) %s", quoteArgv(name, args), time.Since(start).Round(time.Millisecond), outcome(err, len(out)))
	return out, err
}

// LookPath resolves a binary and logs whether it was found. A checker's Available
// gates on this.
func (t *TraceRunner) LookPath(name string) (string, error) {
	path, err := t.inner.LookPath(name)
	if err != nil {
		t.logf("look %s → not found", name)
	} else {
		t.logf("look %s → %s", name, path)
	}
	return path, err
}

func (t *TraceRunner) logf(format string, a ...any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	fmt.Fprintf(t.w, "hostveil[trace] "+format+"\n", a...)
}

func outcome(err error, n int) string {
	if err != nil {
		return "FAILED: " + err.Error()
	}
	return fmt.Sprintf("ok, %d bytes", n)
}

// quoteArgv renders a command so it can be pasted into a shell.
func quoteArgv(name string, args []string) string {
	var b strings.Builder
	b.WriteString(shellQuote(name))
	for _, a := range args {
		b.WriteByte(' ')
		b.WriteString(shellQuote(a))
	}
	return b.String()
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	if !strings.ContainsAny(s, " \t\n'\"\\$`|&;<>()*?[]{}!#~") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
