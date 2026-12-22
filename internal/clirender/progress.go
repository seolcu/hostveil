package clirender

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/seolcu/hostveil/internal/model"
)

// ProgressBufferSize is how much room a caller should give the event channel it
// passes to Engine.Scan. The engine drops events a slow consumer has no room
// for (check.emit), and a scan sends two per domain.
const ProgressBufferSize = 64

// Progress renders live scan progress to w until events is closed: one line,
// rewritten in place, naming the domains still running. It is cleared before
// returning. Callers must pass stderr, because this on stdout would corrupt
// `--json`.
func Progress(w io.Writer, events <-chan model.ScanEvent) {
	running := map[model.Source]bool{}
	var lastWidth int

	redraw := func() {
		names := make([]string, 0, len(running))
		for src := range running {
			names = append(names, src.String())
		}
		sort.Strings(names) // map order would make the line jitter between redraws

		line := ""
		if len(names) > 0 {
			line = "scanning: " + strings.Join(names, " ")
		}
		// Pad to the previous width so a shrinking line leaves no tail behind.
		pad := ""
		if n := lastWidth - len(line); n > 0 {
			pad = strings.Repeat(" ", n)
		}
		fmt.Fprintf(w, "\r%s%s", line, pad)
		lastWidth = len(line)
	}

	for ev := range events {
		if ev.State == model.ScanRunning {
			running[ev.Source] = true
		} else {
			delete(running, ev.Source)
		}
		redraw()
	}

	if lastWidth > 0 {
		fmt.Fprintf(w, "\r%s\r", strings.Repeat(" ", lastWidth))
	}
}
