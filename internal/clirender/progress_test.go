package clirender

import (
	"bytes"
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/textwidth"
)

// lastDrawnFrame returns the final line Progress rendered. Output is
// "\r<frame>\r<frame>…\r<blanks>\r", so the frame before the clearing one is third
// from the end.
func lastDrawnFrame(out string) string {
	frames := strings.Split(out, "\r")
	if len(frames) < 3 {
		return ""
	}
	return frames[len(frames)-3]
}

func TestProgressNamesRunningDomains(t *testing.T) {
	events := make(chan model.ScanEvent, ProgressBufferSize)
	events <- model.ScanEvent{Source: model.SourceCVE, State: model.ScanRunning}
	events <- model.ScanEvent{Source: model.SourceSSH, State: model.ScanRunning}
	close(events)

	var out bytes.Buffer
	Progress(&out, events, 0)

	if !strings.Contains(out.String(), "cve") || !strings.Contains(out.String(), "ssh") {
		t.Errorf("progress did not name the running domains:\n%q", out.String())
	}
}

func TestProgressDropsFinishedDomains(t *testing.T) {
	for _, end := range []model.ScanState{
		model.ScanDone, model.ScanSkipped, model.ScanDegraded, model.ScanError,
	} {
		events := make(chan model.ScanEvent, ProgressBufferSize)
		events <- model.ScanEvent{Source: model.SourceCVE, State: model.ScanRunning}
		events <- model.ScanEvent{Source: model.SourceSSH, State: model.ScanRunning}
		events <- model.ScanEvent{Source: model.SourceCVE, State: end}
		close(events)

		var out bytes.Buffer
		Progress(&out, events, 0)

		final := lastDrawnFrame(out.String())
		if strings.Contains(final, "cve") {
			t.Errorf("a %v domain stayed on the line: %q", end, final)
		}
		if !strings.Contains(final, "ssh") {
			t.Errorf("the still-running domain left the line: %q", final)
		}
	}
}

// The report is printed straight after Progress returns.
func TestProgressClearsItsLine(t *testing.T) {
	events := make(chan model.ScanEvent, ProgressBufferSize)
	events <- model.ScanEvent{Source: model.SourceCompose, State: model.ScanRunning}
	close(events)

	var out bytes.Buffer
	Progress(&out, events, 0)

	got := out.String()
	if !strings.HasSuffix(got, "\r") {
		t.Errorf("progress did not return the cursor to the start of the line: %q", got)
	}
	tail := got[strings.LastIndex(got[:len(got)-1], "\r")+1 : len(got)-1]
	if strings.TrimSpace(tail) != "" {
		t.Errorf("progress left %q on screen instead of blanking it", tail)
	}
}

// Leftover characters would read as domains still running.
func TestProgressBlanksTheTailOfALongerLine(t *testing.T) {
	events := make(chan model.ScanEvent, ProgressBufferSize)
	events <- model.ScanEvent{Source: model.SourceCompose, State: model.ScanRunning}
	events <- model.ScanEvent{Source: model.SourceFilePerms, State: model.ScanRunning}
	events <- model.ScanEvent{Source: model.SourceFilePerms, State: model.ScanDone}
	close(events)

	var out bytes.Buffer
	Progress(&out, events, 0)

	shrunk := lastDrawnFrame(out.String())
	if strings.Contains(shrunk, "fileperms") {
		t.Errorf("the finished domain was still readable after the redraw: %q", shrunk)
	}
	if len(shrunk) < len("scanning: compose fileperms") {
		t.Errorf("redraw %q is shorter than the line it replaced, leaving characters behind", shrunk)
	}
}

func TestProgressWithNoEventsWritesNothing(t *testing.T) {
	events := make(chan model.ScanEvent)
	close(events)

	var out bytes.Buffer
	Progress(&out, events, 0)

	if out.Len() != 0 {
		t.Errorf("wrote %q for an empty scan", out.String())
	}
}

// Every domain starts at once, and their names together are wider than 80 columns.
func TestProgressStaysOnOneRow(t *testing.T) {
	for _, width := range []int{1, 20, 80} {
		events := make(chan model.ScanEvent, ProgressBufferSize)
		for _, src := range model.AllSources() {
			events <- model.ScanEvent{Source: src, State: model.ScanRunning}
		}
		close(events)

		var out bytes.Buffer
		Progress(&out, events, width)

		for _, frame := range strings.Split(out.String(), "\r") {
			if got := textwidth.Of(frame); got >= width {
				t.Errorf("at width %d a frame takes %d columns: %q", width, got, frame)
			}
		}
	}
}
